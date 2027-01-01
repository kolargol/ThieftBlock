import AppKit
import CoreServices
import CryptoKit
import Darwin
import Foundation
import os
import Security

// MARK: - Semantic Version & Signed Update Manifest

public struct SemanticVersion: Comparable, Equatable, Sendable, CustomStringConvertible {
    public let major: Int
    public let minor: Int
    public let patch: Int

    public var description: String { "\(major).\(minor).\(patch)" }

    public init(major: Int, minor: Int, patch: Int) {
        self.major = major
        self.minor = minor
        self.patch = patch
    }

    public init?(parsing raw: String) {
        var cleaned = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if cleaned.hasPrefix("v") || cleaned.hasPrefix("V") {
            cleaned.removeFirst()
        }
        // Strip optional pre-release/metadata suffix if present (`1.1.2-rc1` -> `1.1.2`)
        if let dash = cleaned.firstIndex(of: "-") {
            cleaned = String(cleaned[..<dash])
        }
        let parts = cleaned.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count >= 2 && parts.count <= 3 else { return nil }
        guard let maj = Int(parts[0]), maj >= 0,
              let min = Int(parts[1]), min >= 0 else {
            return nil
        }
        let pat: Int
        if parts.count == 3 {
            guard let p = Int(parts[2]), p >= 0 else { return nil }
            pat = p
        } else {
            pat = 0
        }
        self.major = maj
        self.minor = min
        self.patch = pat
    }

    public static func < (lhs: SemanticVersion, rhs: SemanticVersion) -> Bool {
        if lhs.major != rhs.major { return lhs.major < rhs.major }
        if lhs.minor != rhs.minor { return lhs.minor < rhs.minor }
        return lhs.patch < rhs.patch
    }
}

/// Published JSON manifest hosted at `https://saturn.onefellow.com/d/thieftblock-latest.json`.
public struct UpdateManifest: Codable, Equatable, Sendable {
    public var schemaVersion: Int
    public var version: String
    public var buildNumber: Int?
    public var minimumSystemVersion: String?
    public var publishedAt: String?
    public var downloadURL: String
    public var sha256: String
    public var sizeBytes: Int64?
    public var bundleIdentifier: String?
    public var teamIdentifier: String?
    public var releaseNotes: String?

    public init(
        schemaVersion: Int = 1,
        version: String,
        buildNumber: Int? = nil,
        minimumSystemVersion: String? = "14.0",
        publishedAt: String? = nil,
        downloadURL: String,
        sha256: String,
        sizeBytes: Int64? = nil,
        bundleIdentifier: String? = AutoUpdateSecurityPolicy.expectedBundleID,
        teamIdentifier: String? = AutoUpdateSecurityPolicy.expectedTeamID,
        releaseNotes: String? = nil
    ) {
        self.schemaVersion = schemaVersion
        self.version = version
        self.buildNumber = buildNumber
        self.minimumSystemVersion = minimumSystemVersion
        self.publishedAt = publishedAt
        self.downloadURL = downloadURL
        self.sha256 = sha256
        self.sizeBytes = sizeBytes
        self.bundleIdentifier = bundleIdentifier
        self.teamIdentifier = teamIdentifier
        self.releaseNotes = releaseNotes
    }
}

public enum AutoUpdateError: LocalizedError, Equatable, Sendable {
    case insecureTransport(String)
    case untrustedDownloadHost(String)
    case invalidManifest(String)
    case incompatibleSystemVersion(required: String, current: String)
    case downgradeOrSameVersionRejected(remote: String, current: String)
    case downloadSizeExceeded(Int64)
    case sha256Mismatch(expected: String, actual: String)
    case stagingDirectoryInsecure(String)
    case dmgMountFailed(String)
    case appBundleNotFoundInDMG
    case codeSignatureVerificationFailed(String)
    case bundleMetadataReplayMismatch(expectedVersion: String, actualVersion: String)
    case readOnlyOrTranslocatedInstallLocation(String)
    case installationWritePermissionDenied(String)
    case appManagementPermissionRequired(String)
    case relaunchFailed(String)
    case rollbackFailed(String)
    case networkFailure(String)

    private static func compactDetail(_ raw: String, maxLength: Int = 140) -> String {
        let singleLine = raw
            .components(separatedBy: .whitespacesAndNewlines)
            .filter { !$0.isEmpty }
            .joined(separator: " ")
        guard singleLine.count > maxLength else { return singleLine }
        return String(singleLine.prefix(maxLength - 1)) + "…"
    }

    private static func abbreviateHomePath(_ path: String) -> String {
        (path as NSString).abbreviatingWithTildeInPath
    }

    public var requiresAppManagementSettings: Bool {
        if case .appManagementPermissionRequired = self { return true }
        return false
    }

    public var errorDescription: String? {
        localizedMessage(lang: L10n.current)
    }

    public func localizedMessage(lang: ResolvedLanguage = L10n.current) -> String {
        switch self {
        case .insecureTransport(let detail):
            let d = Self.compactDetail(detail, maxLength: 90)
            return L10n.tr(
                "Blocked insecure update URL (HTTPS required): \(d)",
                "Zablokowano niezabezpieczony adres aktualizacji (wymagane HTTPS): \(d)",
                lang: lang
            )
        case .untrustedDownloadHost(let host):
            let h = Self.compactDetail(host, maxLength: 60)
            return L10n.tr(
                "Blocked update from unpinned host '\(h)'.",
                "Zablokowano aktualizację z nieprzypiętego hosta '\(h)'.",
                lang: lang
            )
        case .invalidManifest(let detail):
            let d = Self.compactDetail(detail, maxLength: 110)
            return L10n.tr(
                "Invalid update manifest: \(d)",
                "Nieprawidłowy manifest aktualizacji: \(d)",
                lang: lang
            )
        case .incompatibleSystemVersion(let required, let current):
            return L10n.tr(
                "Update requires macOS \(required)+ (current: \(current)).",
                "Aktualizacja wymaga macOS \(required)+ (obecny: \(current)).",
                lang: lang
            )
        case .downgradeOrSameVersionRejected(let remote, let current):
            return L10n.tr(
                "Remote version \(remote) is not newer than installed \(current).",
                "Zdalna wersja \(remote) nie jest nowsza od zainstalowanej \(current).",
                lang: lang
            )
        case .downloadSizeExceeded(let bytes):
            return L10n.tr(
                "Update archive (\(bytes) B) exceeds safety limit.",
                "Archiwum aktualizacji (\(bytes) B) przekracza limit bezpieczeństwa.",
                lang: lang
            )
        case .sha256Mismatch(let expected, let actual):
            return L10n.tr(
                "SHA-256 mismatch (expected \(expected.prefix(10))…, got \(actual.prefix(10))…).",
                "Niezgodność SHA-256 (oczekiwano \(expected.prefix(10))…, otrzymano \(actual.prefix(10))…).",
                lang: lang
            )
        case .stagingDirectoryInsecure(let detail):
            let d = Self.compactDetail(detail, maxLength: 110)
            return L10n.tr(
                "Update staging check failed: \(d)",
                "Błąd katalogu roboczego aktualizacji: \(d)",
                lang: lang
            )
        case .dmgMountFailed(let detail):
            let d = Self.compactDetail(detail, maxLength: 100)
            return L10n.tr(
                "Failed to mount update image: \(d)",
                "Nie udało się zamontować obrazu aktualizacji: \(d)",
                lang: lang
            )
        case .appBundleNotFoundInDMG:
            return L10n.tr(
                "ThieftBlock.app was not found inside update image.",
                "Nie znaleziono ThieftBlock.app w obrazie aktualizacji.",
                lang: lang
            )
        case .codeSignatureVerificationFailed(let detail):
            let d = Self.compactDetail(detail, maxLength: 110)
            return L10n.tr(
                "Developer ID signature check failed: \(d)",
                "Weryfikacja podpisu Developer ID nie powiodła się: \(d)",
                lang: lang
            )
        case .bundleMetadataReplayMismatch(let expected, let actual):
            return L10n.tr(
                "Bundle version (\(actual)) does not match manifest (\(expected)).",
                "Wersja pakietu (\(actual)) nie zgadza się z manifestem (\(expected)).",
                lang: lang
            )
        case .readOnlyOrTranslocatedInstallLocation(let path):
            let shortPath = Self.compactDetail(Self.abbreviateHomePath(path), maxLength: 75)
            return L10n.tr(
                "Move ThieftBlock.app to /Applications to update in place (running from \(shortPath)).",
                "Przenieś ThieftBlock.app do /Applications, aby aktualizować automatycznie (uruchomiono z \(shortPath)).",
                lang: lang
            )
        case .installationWritePermissionDenied(let dir):
            let shortDir = Self.compactDetail(Self.abbreviateHomePath(dir), maxLength: 75)
            return L10n.tr(
                "No write permission in '\(shortDir)'. Replace ThieftBlock.app from Finder or use an admin account.",
                "Brak uprawnień zapisu w '\(shortDir)'. Zastąp ThieftBlock.app w Finderze lub użyj konta administratora.",
                lang: lang
            )
        case .appManagementPermissionRequired:
            return L10n.tr(
                "macOS blocked replacing ThieftBlock.app. Allow ThieftBlock in System Settings → Privacy & Security → App Management, then click Install & Restart.",
                "macOS zablokował podmianę ThieftBlock.app. Zezwól ThieftBlock w Ustawienia systemowe → Prywatność i ochrona → Zarządzanie aplikacjami i kliknij Zainstaluj.",
                lang: lang
            )
        case .rollbackFailed(let path):
            return L10n.tr("Update rollback failed. Recover the previous app from \(path).",
                           "Nie udało się cofnąć aktualizacji. Przywróć poprzednią aplikację z \(path).", lang: lang)
        case .relaunchFailed(let detail):
            let d = Self.compactDetail(detail, maxLength: 100)
            return L10n.tr(
                "The updated app could not start (\(d)). The staged update is available for retry.",
                "Nie udało się uruchomić nowej wersji (\(d)). Możesz ponowić instalację.",
                lang: lang
            )
        case .networkFailure(let detail):
            let d = Self.compactDetail(detail, maxLength: 110)
            return L10n.tr(
                "Update check failed: \(d)",
                "Sprawdzanie aktualizacji nie powiodło się: \(d)",
                lang: lang
            )
        }
    }
}

public enum AutoUpdateStatus: Equatable, Sendable {
    case idle
    case checking
    case upToDate(checkedAt: Date)
    case updateAvailable(version: String)
    case downloading(version: String)
    case verifyingSignature(version: String)
    case deferredPendingHeldAlerts(version: String, stagedAppPath: String)
    case readyToInstall(version: String, stagedAppPath: String)
    case installing(version: String)
    case error(message: String)

    public var summaryText: String {
        switch self {
        case .idle:
            return "Automatic updates armed (saturn.onefellow.com)."
        case .checking:
            return "Checking saturn.onefellow.com for signed updates…"
        case .upToDate(let date):
            return "Up to date (checked \(date.formatted(date: .omitted, time: .shortened)))."
        case .updateAvailable(let ver):
            return "New version v\(ver) available."
        case .downloading(let ver):
            return "Downloading ThieftBlock v\(ver)…"
        case .verifyingSignature(let ver):
            return "Verifying SHA-256 & Apple Developer ID signature for v\(ver)…"
        case .deferredPendingHeldAlerts(let ver, _):
            return "v\(ver) verified & staged — waiting for held security alerts to resolve before relaunch."
        case .readyToInstall(let ver, _):
            return "v\(ver) verified & ready — waiting for your confirmation to install & restart."
        case .installing(let ver):
            return "Installing v\(ver) and restarting ThieftBlock…"
        case .error(let msg):
            return msg
        }
    }

    public var pendingVersionBadge: String? {
        switch self {
        case .downloading(let v): return "Downloading v\(v)…"
        case .verifyingSignature(let v): return "Verifying v\(v)…"
        case .deferredPendingHeldAlerts(let v, _), .readyToInstall(let v, _): return "Update v\(v) Ready"
        case .installing(let v): return "Updating to v\(v)…"
        default: return nil
        }
    }

    public func localizedSummaryText(lang: ResolvedLanguage = L10n.current) -> String {
        guard lang == .polish else { return summaryText }
        switch self {
        case .idle:
            return "Automatyczne aktualizacje uzbrojone (saturn.onefellow.com)."
        case .checking:
            return "Sprawdzanie podpisanych aktualizacji na saturn.onefellow.com…"
        case .upToDate(let date):
            return "Aktualna wersja (sprawdzono \(date.formatted(date: .omitted, time: .shortened)))."
        case .updateAvailable(let ver):
            return "Dostępna nowa wersja v\(ver)."
        case .downloading(let ver):
            return "Pobieranie ThieftBlock v\(ver)…"
        case .verifyingSignature(let ver):
            return "Weryfikacja SHA-256 i podpisu Apple Developer ID dla v\(ver)…"
        case .deferredPendingHeldAlerts(let ver, _):
            return "v\(ver) zweryfikowana — oczekuje na rozstrzygnięcie wstrzymanych alertów przed restartem."
        case .readyToInstall(let ver, _):
            return "v\(ver) zweryfikowana i gotowa — kliknij Zainstaluj i uruchom ponownie, aby zaktualizować."
        case .installing(let ver):
            return "Instalowanie v\(ver) i ponowne uruchamianie ThieftBlock…"
        case .error(let msg):
            return msg
        }
    }

    public func localizedPendingVersionBadge(lang: ResolvedLanguage = L10n.current) -> String? {
        guard lang == .polish else { return pendingVersionBadge }
        switch self {
        case .downloading(let v): return "Pobieranie v\(v)…"
        case .verifyingSignature(let v): return "Weryfikacja v\(v)…"
        case .deferredPendingHeldAlerts(let v, _), .readyToInstall(let v, _): return "Aktualizacja v\(v)"
        case .installing(let v): return "Instalacja v\(v)…"
        default: return nil
        }
    }
}

// MARK: - Hardened Security Policy & Pinning Constants

public enum AutoUpdateSecurityPolicy {
    public static let defaultManifestURL = URL(string: "https://saturn.onefellow.com/d/thieftblock-latest.json")!
    public static let pinnedAllowedHosts: Set<String> = ["saturn.onefellow.com"]
    public static let expectedBundleID = "pro.thieftblock.macos"
    public static let expectedTeamID = "74K56878JF"
    public static let maxManifestBytes: Int = 64 * 1024
    public static let maxDMGBytes: Int64 = 200 * 1024 * 1024
    public static let periodicCheckIntervalSeconds: TimeInterval = 6 * 3600 // 6 hours

    /// Apple Security.framework Designated Requirement pinning:
    /// - Anchored to Apple Root CA (`anchor apple generic`)
    /// - Exact bundle identifier (`pro.thieftblock.app`)
    /// - Apple Developer ID Certification Authority intermediate (`1.2.840.113635.100.6.2.6`)
    /// - Apple Developer ID Application leaf certificate (`1.2.840.113635.100.6.1.13`)
    /// - Exact Developer Team ID (`subject.OU = "74K56878JF"`, Zbigniew Zolkiewski)
    public static var pinnedDeveloperIDRequirementString: String {
        """
        anchor apple generic \
        and identifier "\(expectedBundleID)" \
        and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ \
        and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ \
        and certificate leaf[subject.OU] = "\(expectedTeamID)"
        """
    }
}

// MARK: - Bounded update transfers

/// One task per session. URLSession serializes all delegate callbacks on its default
/// delegate queue. Only the cancellation handler accesses the task from another queue.
private final class UpdateTransfer: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    let allowedHosts: Set<String>
    private let limit: Int64
    private let file: FileHandle?
    private let completion: CheckedContinuation<Data, Error>
    private var received: Int64 = 0
    private var manifest = Data()
    private var failure: Error?

    init(allowedHosts: Set<String>, limit: Int64, file: FileHandle?, completion: CheckedContinuation<Data, Error>) {
        self.allowedHosts = allowedHosts
        self.limit = limit
        self.file = file
        self.completion = completion
    }

    private func overflow(_ bytes: Int64) -> AutoUpdateError {
        file == nil ? .invalidManifest("Manifest exceeds the 64 KiB limit.") : .downloadSizeExceeded(bytes)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        guard let http = response as? HTTPURLResponse, (200...299).contains(http.statusCode),
              let url = http.url, url.scheme?.lowercased() == "https",
              let host = url.host?.lowercased(), allowedHosts.contains(host) else {
            failure = AutoUpdateError.networkFailure("Invalid update response.")
            completionHandler(.cancel)
            return
        }
        guard response.expectedContentLength <= limit else {
            failure = overflow(response.expectedContentLength)
            completionHandler(.cancel)
            return
        }
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        guard failure == nil else { return }
        // Count delivered bytes even for compressed, chunked or misreported responses.
        guard Int64(data.count) <= limit - received else {
            failure = overflow(received + Int64(data.count))
            dataTask.cancel()
            return
        }
        do {
            if let file {
                try file.write(contentsOf: data)
            } else {
                manifest.append(data)
            }
            received += Int64(data.count)
        } catch {
            failure = error
            dataTask.cancel()
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        session.finishTasksAndInvalidate()
        if let failure {
            completion.resume(throwing: failure)
        } else if let error {
            completion.resume(throwing: AutoUpdateError.networkFailure(error.localizedDescription))
        } else {
            completion.resume(returning: manifest)
        }
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        guard let targetURL = request.url,
              targetURL.scheme?.lowercased() == "https",
              let host = targetURL.host?.lowercased(),
              allowedHosts.contains(host) else {
            // Immediately abort redirect to plaintext HTTP or unpinned domain
            task.cancel()
            completionHandler(nil)
            return
        }
        completionHandler(request)
    }
}

// MARK: - Hardened macOS Auto-Update Engine

public final class AutoUpdateManager: @unchecked Sendable {
    public let manifestURL: URL
    public let allowedHosts: Set<String>
    private let stagingRootDirectory: URL
    private let configuration: URLSessionConfiguration

    public init(
        manifestURL: URL? = nil,
        allowedHosts: Set<String>? = nil,
        stagingRootDirectory: URL? = nil,
        urlSessionConfiguration: URLSessionConfiguration? = nil
    ) {
        let resolvedURL: URL = {
            if let explicit = manifestURL { return explicit }
            if let plistStr = Bundle.main.infoDictionary?["TBUpdateManifestURL"] as? String,
               let parsed = URL(string: plistStr) {
                return parsed
            }
            return AutoUpdateSecurityPolicy.defaultManifestURL
        }()
        self.manifestURL = resolvedURL

        var hosts = allowedHosts ?? AutoUpdateSecurityPolicy.pinnedAllowedHosts
        if resolvedURL.scheme?.lowercased() == "https", let h = resolvedURL.host?.lowercased() {
            hosts.insert(h)
        }
        self.allowedHosts = Set(hosts.map { $0.lowercased() })

        let defaultStaging = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
            .appendingPathComponent("ThieftBlock/Updates", isDirectory: true)
        self.stagingRootDirectory = stagingRootDirectory ?? defaultStaging

        let config = urlSessionConfiguration ?? {
            let cfg = URLSessionConfiguration.ephemeral
            cfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
            cfg.urlCache = nil
            cfg.httpCookieStorage = nil
            cfg.httpShouldSetCookies = false
            cfg.tlsMinimumSupportedProtocolVersion = .TLSv12
            cfg.timeoutIntervalForRequest = 30
            cfg.timeoutIntervalForResource = 300
            return cfg
        }()
        self.configuration = (config.copy() as? URLSessionConfiguration) ?? config
        self.configuration.urlCache = nil
    }

    private func transfer(_ request: URLRequest, limit: Int64, to file: FileHandle? = nil) async throws -> Data {
        let current = OSAllocatedUnfairLock<URLSessionDataTask?>(initialState: nil)
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { completion in
                let delegate = UpdateTransfer(allowedHosts: allowedHosts, limit: limit, file: file, completion: completion)
                let session = URLSession(configuration: configuration, delegate: delegate, delegateQueue: nil)
                let task = session.dataTask(with: request)
                current.withLock { $0 = task }
                if Task.isCancelled { task.cancel() } else { task.resume() }
            }
        } onCancel: {
            current.withLock { $0 }?.cancel()
        }
    }

    // MARK: - 1. Manifest Validation & Version Comparison

    public func validateEndpointURL(_ url: URL) throws {
        guard url.scheme?.lowercased() == "https" else {
            throw AutoUpdateError.insecureTransport(url.absoluteString)
        }
        guard let host = url.host?.lowercased(), !host.isEmpty, allowedHosts.contains(host) else {
            throw AutoUpdateError.untrustedDownloadHost(url.host ?? "unknown")
        }
    }

    public func parseAndValidateManifest(
        data: Data,
        currentVersion: String,
        currentBuild: Int,
        currentOSVersion: OperatingSystemVersion = ProcessInfo.processInfo.operatingSystemVersion
    ) throws -> (manifest: UpdateManifest, isNewer: Bool) {
        guard !data.isEmpty, data.count <= AutoUpdateSecurityPolicy.maxManifestBytes else {
            throw AutoUpdateError.invalidManifest("Manifest payload size (\(data.count) bytes) is invalid.")
        }

        let manifest: UpdateManifest
        do {
            manifest = try JSONDecoder().decode(UpdateManifest.self, from: data)
        } catch {
            throw AutoUpdateError.invalidManifest(error.localizedDescription)
        }

        guard let remoteSemver = SemanticVersion(parsing: manifest.version) else {
            throw AutoUpdateError.invalidManifest("Malformed semantic version '\(manifest.version)'.")
        }
        guard let installedSemver = SemanticVersion(parsing: currentVersion) else {
            throw AutoUpdateError.invalidManifest("Malformed installed version '\(currentVersion)'.")
        }

        // Validate pinned bundle ID & Team ID in manifest if specified
        if let bundleID = manifest.bundleIdentifier, bundleID != AutoUpdateSecurityPolicy.expectedBundleID {
            throw AutoUpdateError.invalidManifest("Unexpected bundleIdentifier '\(bundleID)'.")
        }
        if let teamID = manifest.teamIdentifier, teamID != AutoUpdateSecurityPolicy.expectedTeamID {
            throw AutoUpdateError.invalidManifest("Unexpected teamIdentifier '\(teamID)'.")
        }

        // Validate 64-character hex SHA-256 digest
        let normalizedSHA = manifest.sha256.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard normalizedSHA.count == 64,
              normalizedSHA.unicodeScalars.allSatisfy({
                  ($0.value >= 48 && $0.value <= 57) || ($0.value >= 97 && $0.value <= 102)
              }) else {
            throw AutoUpdateError.invalidManifest("Manifest sha256 must be a 64-character hex digest.")
        }

        // Validate download URL transport, host pinning & .dmg suffix
        guard let dlURL = URL(string: manifest.downloadURL) else {
            throw AutoUpdateError.invalidManifest("Malformed downloadURL.")
        }
        try validateEndpointURL(dlURL)
        guard dlURL.path.lowercased().hasSuffix(".dmg") else {
            throw AutoUpdateError.invalidManifest("Update downloadURL must point to a signed .dmg disk image.")
        }

        if let remoteBuild = manifest.buildNumber, remoteBuild <= 0 {
            throw AutoUpdateError.invalidManifest("Manifest buildNumber must be a positive integer.")
        }

        if let size = manifest.sizeBytes {
            guard size > 0, size <= AutoUpdateSecurityPolicy.maxDMGBytes else {
                throw AutoUpdateError.downloadSizeExceeded(size)
            }
        }

        // Validate minimum macOS version if specified
        if let minOSStr = manifest.minimumSystemVersion, !minOSStr.isEmpty,
           let minOS = SemanticVersion(parsing: minOSStr) {
            let curOS = SemanticVersion(
                major: currentOSVersion.majorVersion,
                minor: currentOSVersion.minorVersion,
                patch: currentOSVersion.patchVersion
            )
            if curOS < minOS {
                throw AutoUpdateError.incompatibleSystemVersion(
                    required: minOS.description,
                    current: curOS.description
                )
            }
        }

        // Strict monotonic version comparison (blocks downgrades & same-build replays)
        let isNewer: Bool
        if remoteSemver > installedSemver {
            isNewer = true
        } else if remoteSemver == installedSemver,
                  let remoteBuild = manifest.buildNumber,
                  remoteBuild > currentBuild {
            isNewer = true
        } else {
            isNewer = false
        }

        var normalizedManifest = manifest
        normalizedManifest.sha256 = normalizedSHA
        return (normalizedManifest, isNewer)
    }

    public func fetchLatestManifest(
        currentVersion: String,
        currentBuild: Int
    ) async throws -> (manifest: UpdateManifest, isNewer: Bool) {
        try validateEndpointURL(manifestURL)

        var request = URLRequest(url: manifestURL)
        request.httpMethod = "GET"
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("ThieftBlock/\(currentVersion) (macOS)", forHTTPHeaderField: "User-Agent")

        let data = try await transfer(request, limit: Int64(AutoUpdateSecurityPolicy.maxManifestBytes))
        return try parseAndValidateManifest(
            data: data,
            currentVersion: currentVersion,
            currentBuild: currentBuild
        )
    }

    // MARK: - 2. Secure `0700` Staging, SHA-256 Verification & Cryptographic `SecRequirement` Check

    /// Creates and verifies an owner-only (`0700`, non-symlink) staging session directory under `Application Support/ThieftBlock/Updates/`.
    public func createSecureStagingSessionDirectory() throws -> URL {
        let physRoot = SecureFileIO.physicalSystemPath(stagingRootDirectory.path)
        var rootStat = stat()
        if lstat(physRoot, &rootStat) != 0 {
            guard errno == ENOENT else {
                throw AutoUpdateError.stagingDirectoryInsecure("Cannot lstat '\(stagingRootDirectory.path)'.")
            }
            do {
                try FileManager.default.createDirectory(
                    atPath: physRoot,
                    withIntermediateDirectories: true,
                    attributes: [.posixPermissions: 0o700]
                )
            } catch {
                throw AutoUpdateError.stagingDirectoryInsecure(error.localizedDescription)
            }
        } else if (rootStat.st_mode & S_IFMT) != S_IFDIR || rootStat.st_uid != getuid() {
            throw AutoUpdateError.stagingDirectoryInsecure("'\(stagingRootDirectory.path)' is a symlink, non-directory, or foreign-owned.")
        }

        let rootFD = open(physRoot, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_CLOEXEC)
        guard rootFD >= 0 else {
            throw AutoUpdateError.stagingDirectoryInsecure("'\(stagingRootDirectory.path)' contains a symlink component or cannot be opened.")
        }
        defer { close(rootFD) }

        var verifiedRootStat = stat()
        guard fstat(rootFD, &verifiedRootStat) == 0,
              (verifiedRootStat.st_mode & S_IFMT) == S_IFDIR,
              verifiedRootStat.st_uid == getuid() else {
            throw AutoUpdateError.stagingDirectoryInsecure("'\(stagingRootDirectory.path)' failed directory ownership verification.")
        }
        if (verifiedRootStat.st_mode & 0o777) != 0o700 {
            guard fchmod(rootFD, 0o700) == 0 else {
                throw AutoUpdateError.stagingDirectoryInsecure("Failed to tighten permissions on '\(stagingRootDirectory.path)'.")
            }
        }
        try Self.verifySecureOwnedDirectory(atPath: stagingRootDirectory.path)

        let sessionName = "session-\(UUID().uuidString)"
        guard mkdirat(rootFD, sessionName, 0o700) == 0 else {
            throw AutoUpdateError.stagingDirectoryInsecure("Cannot create staging session '\(sessionName)'.")
        }
        let sessionDir = stagingRootDirectory.appendingPathComponent(sessionName, isDirectory: true)
        try Self.verifySecureOwnedDirectory(atPath: sessionDir.path)
        return sessionDir
    }

    public static func verifySecureOwnedDirectory(atPath path: String) throws {
        let physPath = SecureFileIO.physicalSystemPath(path)
        var st = stat()
        guard lstat(physPath, &st) == 0 else {
            throw AutoUpdateError.stagingDirectoryInsecure("Cannot lstat '\(path)'.")
        }
        guard (st.st_mode & S_IFMT) == S_IFDIR else {
            throw AutoUpdateError.stagingDirectoryInsecure("'\(path)' is a symlink or non-directory.")
        }
        let fd = open(physPath, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_CLOEXEC)
        guard fd >= 0 else {
            throw AutoUpdateError.stagingDirectoryInsecure("'\(path)' traverses a symlink or non-directory parent.")
        }
        defer { close(fd) }
        var fst = stat()
        guard fstat(fd, &fst) == 0,
              (fst.st_mode & S_IFMT) == S_IFDIR,
              fst.st_dev == st.st_dev,
              fst.st_ino == st.st_ino else {
            throw AutoUpdateError.stagingDirectoryInsecure("'\(path)' changed during verification.")
        }
        guard fst.st_uid == getuid() else {
            throw AutoUpdateError.stagingDirectoryInsecure("'\(path)' is not owned by current UID.")
        }
        guard (fst.st_mode & 0o077) == 0 else {
            throw AutoUpdateError.stagingDirectoryInsecure("'\(path)' has group/world permissions (\(String(fst.st_mode & 0o777, radix: 8))).")
        }
    }

    public static func verifyFileSHA256(atPath path: String, expectedHex: String, expectedSizeBytes: Int64? = nil) throws {
        var st = stat()
        guard lstat(path, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else {
            throw AutoUpdateError.stagingDirectoryInsecure("Staged archive '\(path)' is not a regular file.")
        }
        if st.st_size > AutoUpdateSecurityPolicy.maxDMGBytes {
            throw AutoUpdateError.downloadSizeExceeded(st.st_size)
        }
        if let expectedSize = expectedSizeBytes, expectedSize > 0, st.st_size != expectedSize {
            throw AutoUpdateError.invalidManifest("Downloaded DMG size (\(st.st_size) B) != manifest sizeBytes (\(expectedSize) B).")
        }
        guard let actualHex = CodeSignatureInspector.sha256Hex(forFileAt: path)?.lowercased() else {
            throw AutoUpdateError.stagingDirectoryInsecure("Unable to compute SHA-256 of '\(path)'.")
        }
        let cleanExpected = expectedHex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard actualHex == cleanExpected else {
            throw AutoUpdateError.sha256Mismatch(expected: cleanExpected, actual: actualHex)
        }
    }

    /// Performs deep, strict `Security.framework` cryptographic validation of a staged `.app` bundle against
    /// `requirementString` (defaulting to Apple Root CA + Developer ID Application + Team ID `74K56878JF` + Bundle ID `pro.thieftblock.app`),
    /// and verifies `Info.plist` version metadata matches `manifest` to defeat old-version replay attacks.
    public static func verifyStagedAppBundle(
        at appBundleURL: URL,
        expectedVersion: String,
        expectedBuildNumber: Int?,
        requirementString: String = AutoUpdateSecurityPolicy.pinnedDeveloperIDRequirementString
    ) throws {
        var st = stat()
        guard lstat(appBundleURL.path, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR else {
            throw AutoUpdateError.codeSignatureVerificationFailed("Bundle at '\(appBundleURL.path)' is missing or is a symlink.")
        }

        var staticCode: SecStaticCode?
        let createStatus = SecStaticCodeCreateWithPath(appBundleURL as CFURL, [], &staticCode)
        guard createStatus == errSecSuccess, let code = staticCode else {
            throw AutoUpdateError.codeSignatureVerificationFailed("SecStaticCodeCreateWithPath failed (\(createStatus)).")
        }

        var requirement: SecRequirement?
        let reqStatus = SecRequirementCreateWithString(requirementString as CFString, [], &requirement)
        guard reqStatus == errSecSuccess, let compiledReq = requirement else {
            throw AutoUpdateError.codeSignatureVerificationFailed("Failed to compile SecRequirement (\(reqStatus)).")
        }

        let strictFlags = SecCSFlags(rawValue:
            kSecCSCheckAllArchitectures
            | kSecCSCheckNestedCode
            | kSecCSStrictValidate
        )
        var cfError: Unmanaged<CFError>?
        let validStatus = SecStaticCodeCheckValidityWithErrors(code, strictFlags, compiledReq, &cfError)
        if validStatus != errSecSuccess {
            let errDetail: String
            if let err = cfError?.takeRetainedValue() {
                errDetail = (CFErrorCopyDescription(err) as String?) ?? "OSStatus \(validStatus)"
            } else {
                errDetail = "OSStatus \(validStatus)"
            }
            throw AutoUpdateError.codeSignatureVerificationFailed(errDetail)
        }

        // Anti-replay check: Info.plist is cryptographically sealed by CodeResources under kSecCSStrictValidate.
        // Verify its version & build actually match the manifest (and fail closed on missing/malformed CFBundleVersion, CWE-494)
        // so an older signed DMG cannot be replayed as a newer release!
        let infoPlistURL = appBundleURL.appendingPathComponent("Contents/Info.plist")
        guard let plistData = (try? SecureFileIO.readOwnedRegularFile(
                  at: infoPlistURL,
                  maxBytes: 1_048_576,
                  requireCurrentUID: false
              )) ?? nil,
              let plist = try? PropertyListSerialization.propertyList(from: plistData, format: nil) as? [String: Any],
              let bundleShortVer = plist["CFBundleShortVersionString"] as? String,
              let bundleSemver = SemanticVersion(parsing: bundleShortVer),
              let manifestSemver = SemanticVersion(parsing: expectedVersion) else {
            throw AutoUpdateError.codeSignatureVerificationFailed("Missing or unreadable Contents/Info.plist in staged bundle.")
        }

        guard bundleSemver == manifestSemver else {
            throw AutoUpdateError.bundleMetadataReplayMismatch(
                expectedVersion: expectedVersion,
                actualVersion: bundleShortVer
            )
        }

        let rawBuildString: String? = {
            if let s = plist["CFBundleVersion"] as? String {
                return s.trimmingCharacters(in: .whitespacesAndNewlines)
            }
            if let n = plist["CFBundleVersion"] as? NSNumber {
                return n.stringValue
            }
            return nil
        }()
        guard let rawBuild = rawBuildString,
              !rawBuild.isEmpty,
              let actualBuild = Int(rawBuild),
              actualBuild > 0 else {
            throw AutoUpdateError.codeSignatureVerificationFailed("Missing or malformed CFBundleVersion in staged Contents/Info.plist.")
        }

        if let expectedBuild = expectedBuildNumber, actualBuild != expectedBuild {
            throw AutoUpdateError.bundleMetadataReplayMismatch(
                expectedVersion: "\(expectedVersion) (\(expectedBuild))",
                actualVersion: "\(bundleShortVer) (\(actualBuild))"
            )
        }
    }

    // MARK: - 3. Download, Mount Read-Only DMG, Copy & Verify Staged `.app`

    public func downloadAndStageVerifiedUpdate(
        manifest: UpdateManifest,
        currentVersion: String,
        currentBuild: Int,
        onPhaseChange: (@Sendable (AutoUpdateStatus) -> Void)? = nil
    ) async throws -> (stagedAppURL: URL, sessionDir: URL) {
        // Re-verify anti-downgrade & URL pinning before starting download
        guard let remoteSemver = SemanticVersion(parsing: manifest.version),
              let currentSemver = SemanticVersion(parsing: currentVersion) else {
            throw AutoUpdateError.invalidManifest("Invalid semantic version string.")
        }
        let isNewer = (remoteSemver > currentSemver)
            || (remoteSemver == currentSemver && (manifest.buildNumber ?? 0) > currentBuild)
        guard isNewer else {
            throw AutoUpdateError.downgradeOrSameVersionRejected(
                remote: manifest.version,
                current: currentVersion
            )
        }

        guard let downloadURL = URL(string: manifest.downloadURL) else {
            throw AutoUpdateError.invalidManifest("Malformed downloadURL.")
        }
        try validateEndpointURL(downloadURL)

        pruneStaleUpdateSessions()
        let sessionDir = try createSecureStagingSessionDirectory()
        let dmgURL = sessionDir.appendingPathComponent("update.dmg")
        let mountPointURL = sessionDir.appendingPathComponent("mnt", isDirectory: true)
        let stagedContainerURL = sessionDir.appendingPathComponent("Staged", isDirectory: true)
        let stagedAppURL = stagedContainerURL.appendingPathComponent("ThieftBlock.app", isDirectory: true)

        do {
            onPhaseChange?(.downloading(version: manifest.version))

            var request = URLRequest(url: downloadURL)
            request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
            let fm = FileManager.default
            let limit = min(manifest.sizeBytes ?? AutoUpdateSecurityPolicy.maxDMGBytes, AutoUpdateSecurityPolicy.maxDMGBytes)
            guard limit > 0 else { throw AutoUpdateError.invalidManifest("Invalid archive size.") }
            let fd = open(dmgURL.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
            guard fd >= 0 else { throw AutoUpdateError.stagingDirectoryInsecure("Cannot create update archive.") }
            let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
            do {
                _ = try await transfer(request, limit: limit, to: file)
                try file.close()
            } catch {
                try? file.close()
                throw error
            }

            // Gate 1: Verify exact SHA-256 & byte size BEFORE touching hdiutil
            onPhaseChange?(.verifyingSignature(version: manifest.version))
            try Self.verifyFileSHA256(
                atPath: dmgURL.path,
                expectedHex: manifest.sha256,
                expectedSizeBytes: manifest.sizeBytes
            )

            // Gate 2: Mount read-only, non-browsable, noautoopen inside our 0700 session directory
            try fm.createDirectory(at: mountPointURL, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
            try fm.createDirectory(at: stagedContainerURL, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])

            try Self.attachReadOnlyDMG(dmgPath: dmgURL.path, mountPointPath: mountPointURL.path)
            defer {
                Self.detachDMG(mountPointPath: mountPointURL.path)
                try? fm.removeItem(at: dmgURL)
            }

            let mountedAppURL = mountPointURL.appendingPathComponent("ThieftBlock.app", isDirectory: true)
            var mountedStat = stat()
            guard lstat(mountedAppURL.path, &mountedStat) == 0,
                  (mountedStat.st_mode & S_IFMT) == S_IFDIR else {
                throw AutoUpdateError.appBundleNotFoundInDMG
            }

            // Copy bundle out of the mounted volume into our private 0700 APFS directory BEFORE signature verification
            // so zero TOCTOU modification is possible between verification and installation!
            try Self.copyAppBundleWithDitto(from: mountedAppURL.path, to: stagedAppURL.path)

            // Gate 3: Strict Apple Developer ID (`74K56878JF`) + Bundle ID (`pro.thieftblock.app`) + Info.plist anti-replay check
            try Self.verifyStagedAppBundle(
                at: stagedAppURL,
                expectedVersion: manifest.version,
                expectedBuildNumber: manifest.buildNumber
            )

            // Clear quarantine xattr ONLY after Apple Developer ID signature & SHA-256 verification succeeded
            removexattr(stagedAppURL.path, "com.apple.quarantine", 0)
            Self.stripQuarantineRecursively(atPath: stagedAppURL.path)

            return (stagedAppURL, sessionDir)
        } catch {
            try? FileManager.default.removeItem(at: sessionDir)
            throw error
        }
    }

    // MARK: - 4. Safe In-Process Atomic Bundle Replacement & macOS Tahoe Relaunch

    /// Resolves Gatekeeper App Translocation URLs (`/private/var/folders/.../AppTranslocation/.../d/ThieftBlock.app`)
    /// back to the real on-disk `.app` bundle URL when available via `Security.framework`.
    public static func resolveUntranslocatedBundleURL(_ appURL: URL) -> URL {
        let rawPath = appURL.standardizedFileURL.path
        guard rawPath.contains("/AppTranslocation/") else {
            return appURL.standardizedFileURL
        }
        typealias SecTranslocateCreateOriginalFn = @convention(c) (CFURL, UnsafeMutablePointer<Unmanaged<CFError>?>?) -> Unmanaged<CFURL>?
        guard let secHandle = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_LAZY),
              let sym = dlsym(secHandle, "SecTranslocateCreateOriginalPathForURL") else {
            return appURL.standardizedFileURL
        }
        let fn = unsafeBitCast(sym, to: SecTranslocateCreateOriginalFn.self)
        var err: Unmanaged<CFError>?
        if let resolved = fn(appURL as CFURL, &err)?.takeRetainedValue() as URL? {
            return resolved.standardizedFileURL
        }
        return appURL.standardizedFileURL
    }

    public static func validateTargetInstallBundleURL(_ currentAppURL: URL) throws {
        let path = currentAppURL.standardizedFileURL.path
        guard path.hasSuffix(".app") else {
            throw AutoUpdateError.readOnlyOrTranslocatedInstallLocation(path)
        }
        // Refuse to overwrite a read-only mounted DMG (`/Volumes/...`), unresolved App Translocation mount, or Xcode DerivedData build
        if path.hasPrefix("/Volumes/")
            || path.contains("/AppTranslocation/")
            || path.contains("/DerivedData/")
            || path.contains("/ThieftBlockDerivedData/") {
            throw AutoUpdateError.readOnlyOrTranslocatedInstallLocation(path)
        }

        let parentDir = currentAppURL.deletingLastPathComponent().path
        guard FileManager.default.isWritableFile(atPath: parentDir) else {
            throw AutoUpdateError.installationWritePermissionDenied(parentDir)
        }
    }

    private static func classifyBundleWriteError(_ error: Error, targetPath: String, parentDir: String) -> AutoUpdateError {
        if let autoErr = error as? AutoUpdateError {
            if case .stagingDirectoryInsecure(let msg) = autoErr {
                let lower = msg.lowercased()
                if lower.contains("operation not permitted") {
                    return .appManagementPermissionRequired(targetPath)
                }
                if lower.contains("permission denied") {
                    return FileManager.default.isWritableFile(atPath: parentDir)
                        ? .appManagementPermissionRequired(targetPath)
                        : .installationWritePermissionDenied(parentDir)
                }
            }
            return autoErr
        }

        let nsErr = error as NSError
        let underlyingPOSIX = (nsErr.userInfo[NSUnderlyingErrorKey] as? NSError)
        if nsErr.domain == NSPOSIXErrorDomain && nsErr.code == Int(EPERM) {
            return .appManagementPermissionRequired(targetPath)
        }
        if underlyingPOSIX?.domain == NSPOSIXErrorDomain && underlyingPOSIX?.code == Int(EPERM) {
            return .appManagementPermissionRequired(targetPath)
        }
        if nsErr.domain == NSCocoaErrorDomain && nsErr.code == NSFileWriteNoPermissionError {
            return FileManager.default.isWritableFile(atPath: parentDir)
                ? .appManagementPermissionRequired(targetPath)
                : .installationWritePermissionDenied(parentDir)
        }
        if (nsErr.domain == NSPOSIXErrorDomain && nsErr.code == Int(EACCES))
            || (underlyingPOSIX?.domain == NSPOSIXErrorDomain && underlyingPOSIX?.code == Int(EACCES)) {
            return .installationWritePermissionDenied(parentDir)
        }
        return .installationWritePermissionDenied(error.localizedDescription)
    }

    /// Performs the atomic APFS bundle swap **in-process** while ThieftBlock is still alive (so macOS Tahoe
    /// properly attributes any `App Management` TCC check to ThieftBlock and never strand-kills an orphaned `/bin/sh`
    /// inside a terminating `runningboardd` application coalition), re-registers the bundle with LaunchServices,
    /// spawns a fresh independent application instance via `NSWorkspace` / LaunchServices, and terminates cleanly.
    public func installVerifiedStagedAppAndRelaunch(
        stagedAppURL: URL,
        manifest: UpdateManifest,
        targetAppURL: URL = Bundle.main.bundleURL,
        prepareForRelaunch: (@MainActor () -> Void)? = nil,
        relaunchHandler: (@Sendable (URL) async throws -> Void)? = nil,
        triggerCleanTermination: @MainActor () -> Void
    ) async throws {
        let resolvedTargetURL = Self.resolveUntranslocatedBundleURL(targetAppURL)
        try Self.validateTargetInstallBundleURL(resolvedTargetURL)

        // Re-verify staged bundle immediately prior to swap
        try Self.verifyStagedAppBundle(
            at: stagedAppURL,
            expectedVersion: manifest.version,
            expectedBuildNumber: manifest.buildNumber
        )

        let fm = FileManager.default
        let targetStandardURL = resolvedTargetURL.standardizedFileURL
        let parentDirURL = targetStandardURL.deletingLastPathComponent()
        let swapToken = UUID().uuidString.prefix(8)
        let adjacentTempAppURL = parentDirURL.appendingPathComponent(".ThieftBlock-update-\(swapToken).app", isDirectory: true)
        guard !fm.fileExists(atPath: adjacentTempAppURL.path) else {
            throw CocoaError(.fileWriteFileExists)
        }

        // Bring app active before touching `/Applications` so macOS Tahoe `tccd` can present the native
        // App Management consent dialog if not yet granted.
        await MainActor.run {
            NSApp.activate(ignoringOtherApps: true)
        }

        // Step 1: Copy verified bundle onto target filesystem (`/Applications/.ThieftBlock-update-XXXX.app`)
        do {
            try Self.copyAppBundleWithDitto(from: stagedAppURL.path, to: adjacentTempAppURL.path)
        } catch {
            try? fm.removeItem(at: adjacentTempAppURL)
            throw Self.classifyBundleWriteError(error, targetPath: targetStandardURL.path, parentDir: parentDirURL.path)
        }
        Self.stripQuarantineRecursively(atPath: adjacentTempAppURL.path)

        // Step 2: Re-verify cryptographic Developer ID signature & version in-place on target volume
        do {
            try Self.verifyStagedAppBundle(
                at: adjacentTempAppURL,
                expectedVersion: manifest.version,
                expectedBuildNumber: manifest.buildNumber
            )
        } catch {
            try? fm.removeItem(at: adjacentTempAppURL)
            throw error
        }

        // Step 3: Disarm active monitors & close TCC-watched O_EVTONLY FDs BEFORE mutating `targetStandardURL` on disk.
        // This prevents the running old process (CDHash_1) from triggering TCC checks while on-disk static code holds CDHash_2
        // (`errSecCSStaticCodeChanged` / `-67061`, which can invalidate `tccd`'s Full Disk Access session cache).
        if let prepareForRelaunch {
            await MainActor.run {
                prepareForRelaunch()
            }
        }

        // Exchange bundles on the target filesystem. The old app remains at the temporary path until launch succeeds.
        let hadExistingTarget = fm.fileExists(atPath: targetStandardURL.path)
        let flags = UInt32(hadExistingTarget ? RENAME_SWAP : RENAME_EXCL)
        if renamex_np(adjacentTempAppURL.path, targetStandardURL.path, flags) != 0 {
            let error = NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
            try? fm.removeItem(at: adjacentTempAppURL)
            throw Self.classifyBundleWriteError(error, targetPath: targetStandardURL.path, parentDir: parentDirURL.path)
        }

        _ = LSRegisterURL(targetStandardURL as CFURL, true)
        do {
            if let relaunchHandler {
                try await relaunchHandler(targetStandardURL)
            } else {
                try await Self.launchReplacementApplicationInstance(at: targetStandardURL)
            }
        } catch {
            if hadExistingTarget {
                guard renamex_np(adjacentTempAppURL.path, targetStandardURL.path, UInt32(RENAME_SWAP)) == 0 else {
                    throw AutoUpdateError.rollbackFailed(adjacentTempAppURL.path)
                }
                _ = LSRegisterURL(targetStandardURL as CFURL, true)
                try? fm.removeItem(at: adjacentTempAppURL)
            }
            throw error
        }

        if hadExistingTarget { try? fm.removeItem(at: adjacentTempAppURL) }
        let sessionDirURL = stagedAppURL.deletingLastPathComponent().deletingLastPathComponent()
        if sessionDirURL.lastPathComponent.hasPrefix("session-") {
            try? fm.removeItem(at: sessionDirURL)
        }

        await MainActor.run {
            triggerCleanTermination()
        }
    }

    private static func launchReplacementApplicationInstance(at targetAppURL: URL) async throws {
        let config = NSWorkspace.OpenConfiguration()
        config.createsNewApplicationInstance = true
        config.activates = false
        config.promptsUserIfNeeded = false

        do {
            _ = try await NSWorkspace.shared.openApplication(at: targetAppURL, configuration: config)
            return
        } catch {
            // Fallback to LaunchServices `/usr/bin/open -n` XPC call
            let openProc = Process()
            openProc.executableURL = URL(fileURLWithPath: "/usr/bin/open")
            openProc.arguments = ["-n", targetAppURL.path]
            let errPipe = Pipe()
            openProc.standardInput = FileHandle.nullDevice
            openProc.standardOutput = FileHandle.nullDevice
            openProc.standardError = errPipe
            try openProc.run()
            openProc.waitUntilExit()

            if openProc.terminationStatus != 0 {
                let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
                let detail = String(data: errData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines)
                    ?? error.localizedDescription
                throw AutoUpdateError.relaunchFailed(detail)
            }
        }
    }

    public func pruneStaleUpdateSessions() {
        let fm = FileManager.default
        guard let entries = try? fm.contentsOfDirectory(
            at: stagingRootDirectory,
            includingPropertiesForKeys: [.creationDateKey],
            options: [.skipsHiddenFiles]
        ) else {
            return
        }
        let cutoff = Date().addingTimeInterval(-3600)
        for entry in entries where entry.lastPathComponent.hasPrefix("session-") {
            let created = (try? entry.resourceValues(forKeys: [.creationDateKey]).creationDate) ?? .distantPast
            if created < cutoff {
                Self.detachDMG(mountPointPath: entry.appendingPathComponent("mnt").path)
                try? fm.removeItem(at: entry)
            }
        }
    }

    // MARK: - Subprocess Helpers (`hdiutil`, `ditto`, Quarantine Cleanup)

    private static func attachReadOnlyDMG(dmgPath: String, mountPointPath: String) throws {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/hdiutil")
        proc.arguments = [
            "attach",
            dmgPath,
            "-mountpoint", mountPointPath,
            "-readonly",
            "-nobrowse",
            "-noautoopen",
            "-quiet"
        ]
        let errPipe = Pipe()
        proc.standardInput = FileHandle.nullDevice
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = errPipe
        try proc.run()
        proc.waitUntilExit()

        guard proc.terminationStatus == 0 else {
            let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
            let errMsg = String(data: errData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "exit \(proc.terminationStatus)"
            throw AutoUpdateError.dmgMountFailed(errMsg)
        }
    }

    private static func detachDMG(mountPointPath: String) {
        guard FileManager.default.fileExists(atPath: mountPointPath) else { return }
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/hdiutil")
        proc.arguments = ["detach", mountPointPath, "-force", "-quiet"]
        proc.standardInput = FileHandle.nullDevice
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        try? proc.run()
        proc.waitUntilExit()
    }

    private static func copyAppBundleWithDitto(from srcPath: String, to dstPath: String) throws {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/ditto")
        proc.arguments = [srcPath, dstPath]
        let errPipe = Pipe()
        proc.standardInput = FileHandle.nullDevice
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = errPipe
        try proc.run()
        proc.waitUntilExit()

        guard proc.terminationStatus == 0 else {
            let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
            let errMsg = String(data: errData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "ditto exit \(proc.terminationStatus)"
            throw AutoUpdateError.stagingDirectoryInsecure(errMsg)
        }
    }

    private static func stripQuarantineRecursively(atPath bundlePath: String) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/xattr")
        proc.arguments = ["-dr", "com.apple.quarantine", bundlePath]
        proc.standardInput = FileHandle.nullDevice
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        try? proc.run()
        proc.waitUntilExit()
    }
}
