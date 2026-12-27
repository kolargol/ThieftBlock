import Foundation

public enum IdentityHealth: String, Codable, Sendable {
    case verified = "Verified"
    case notInstalled = "Not Installed"
    case tamperedOrHijacked = "Hijacked / Tampered"

    public func localizedTitle(lang: ResolvedLanguage = L10n.current) -> String {
        guard lang == .polish else { return rawValue }
        switch self {
        case .verified: return "Zweryfikowano"
        case .notInstalled: return "Niezainstalowano"
        case .tamperedOrHijacked: return "Podmieniono / Naruszono"
        }
    }
}

public struct AppIdentityReport: Codable, Identifiable, Equatable, Sendable {
    public var id: String
    public var vaultName: String
    public var vendor: String
    public var iconSymbol: String
    public var appPath: String
    public var health: IdentityHealth
    public var signature: CodeSignatureSummary
    public var expectedTeamIDs: Set<String>
    public var issues: [String]
    public var checkedAt: Date

    public init(
        id: String,
        vaultName: String,
        vendor: String,
        iconSymbol: String,
        appPath: String,
        health: IdentityHealth,
        signature: CodeSignatureSummary,
        expectedTeamIDs: Set<String>,
        issues: [String] = [],
        checkedAt: Date = Date()
    ) {
        self.id = id
        self.vaultName = vaultName
        self.vendor = vendor
        self.iconSymbol = iconSymbol
        self.appPath = appPath
        self.health = health
        self.signature = signature
        self.expectedTeamIDs = expectedTeamIDs
        self.issues = issues
        self.checkedAt = checkedAt
    }
}

public struct CredentialAuditItem: Codable, Identifiable, Equatable, Sendable {
    struct PermissionRepair: Codable, Equatable, Sendable {
        let device: Int32
        let inode: UInt64
        let isDirectory: Bool
        let mode: UInt16
    }

    var permissionRepair: PermissionRepair?
    var isCustom: Bool { id.hasPrefix("custom:") }
    public var id: String
    public var label: String
    public var path: String
    public var exists: Bool
    public var posixPermissionsOctal: String
    public var isImmutableLocked: Bool
    public var isSecure: Bool
    public var recommendation: String

    public init(
        id: String,
        label: String,
        path: String,
        exists: Bool,
        posixPermissionsOctal: String,
        isImmutableLocked: Bool,
        isSecure: Bool,
        recommendation: String
    ) {
        self.id = id
        self.label = label
        self.path = path
        self.exists = exists
        self.posixPermissionsOctal = posixPermissionsOctal
        self.isImmutableLocked = isImmutableLocked
        self.isSecure = isSecure
        self.recommendation = recommendation
    }
}

public struct PersistenceWatchEntry: Codable, Identifiable, Equatable, Sendable {
    public enum Availability: String, Codable, Sendable { case missing, unreadable }
    public var availability: Availability?
    public var id: String
    public var locationType: String
    public var path: String
    public var sha256: String
    public var modifiedAt: Date
    public var isNewlyAddedOrChanged: Bool
    public var isNewlyAdded: Bool

    public init(
        id: String,
        locationType: String,
        path: String,
        sha256: String,
        modifiedAt: Date,
        isNewlyAddedOrChanged: Bool = false,
        isNewlyAdded: Bool = false
    ) {
        self.id = id
        self.locationType = locationType
        self.path = path
        self.sha256 = sha256
        self.modifiedAt = modifiedAt
        self.isNewlyAddedOrChanged = isNewlyAddedOrChanged
        self.isNewlyAdded = isNewlyAdded
    }
}
