import Foundation

public enum VaultCategory: String, Codable, CaseIterable, Identifiable, Sendable {
    case browser = "Browsers"
    case mailClient = "Mail Clients"
    case passwordManager = "Password Managers & Keychain"
    case shellCredential = "Shell & Cloud Secrets"
    case canaryTrap = "Canary Tripwires"
    case custom = "Custom Secrets"
    case agentWorkspace = "Agent Workspaces"

    public var id: String { rawValue }

    public var symbolName: String {
        switch self {
        case .browser: return "globe"
        case .mailClient: return "envelope.badge.shield.half.filled"
        case .passwordManager: return "key.viewfinder"
        case .shellCredential: return "terminal.fill"
        case .canaryTrap: return "sensor.tag.radiowaves.forward.fill"
        case .custom: return "lock.doc.fill"
        case .agentWorkspace: return "folder.badge.gearshape"
        }
    }

    public func localizedTitle(lang: ResolvedLanguage = L10n.current) -> String {
        guard lang == .polish else { return rawValue }
        switch self {
        case .browser: return "Przeglądarki"
        case .mailClient: return "Programy pocztowe"
        case .passwordManager: return "Menedżery haseł i Pęk kluczy"
        case .shellCredential: return "Sekrety powłoki i chmury"
        case .canaryTrap: return "Pułapki Canary"
        case .custom: return "Własne sekrety"
        case .agentWorkspace: return "Obszary robocze agentów"
        }
    }
}

public enum VaultProtectionMode: String, Codable, CaseIterable, Identifiable, Sendable {
    case armedHold = "Armed (Hold & Ask)"
    case strictStop = "Strict (Auto-Stop)"
    case watchOnly = "Watch Only"
    case disabled = "Disabled"

    public var id: String { rawValue }

    public var shortLabel: String {
        switch self {
        case .armedHold: return "Armed"
        case .strictStop: return "Strict"
        case .watchOnly: return "Watched"
        case .disabled: return "Off"
        }
    }

    public func localizedTitle(lang: ResolvedLanguage = L10n.current) -> String {
        guard lang == .polish else { return rawValue }
        switch self {
        case .armedHold: return "Uzbrojony (wstrzymaj i pytaj)"
        case .strictStop: return "Ścisły (auto-blokada)"
        case .watchOnly: return "Tylko nadzór"
        case .disabled: return "Wyłączony"
        }
    }

    public func localizedTopBarTitle(lang: ResolvedLanguage = L10n.current) -> String {
        guard lang == .polish else { return rawValue }
        switch self {
        case .armedHold: return "Uzbrojony (pytaj)"
        case .strictStop: return "Ścisły (blokuj)"
        case .watchOnly: return "Tylko nadzór"
        case .disabled: return "Wyłączony"
        }
    }

    public func localizedShortLabel(lang: ResolvedLanguage = L10n.current) -> String {
        guard lang == .polish else { return shortLabel }
        switch self {
        case .armedHold: return "Uzbrojony"
        case .strictStop: return "Ścisły"
        case .watchOnly: return "Nadzór"
        case .disabled: return "Wył."
        }
    }
}

/// Fail-closed auto-timeout policy for unanswered background `SIGSTOP` holds (`CWE-636`).
/// Only offers indefinite hold (default) or automatic `SIGKILL` termination — never automatic approval.
public enum UnattendedHoldTimeout: String, Codable, CaseIterable, Identifiable, Sendable {
    case indefinite = "indefinite"
    case denyAfter1Minute = "deny_1m"
    case denyAfter2Minutes = "deny_2m"
    case denyAfter5Minutes = "deny_5m"
    case denyAfter15Minutes = "deny_15m"

    public var id: String { rawValue }

    public var timeoutSeconds: TimeInterval? {
        switch self {
        case .indefinite: return nil
        case .denyAfter1Minute: return 60
        case .denyAfter2Minutes: return 120
        case .denyAfter5Minutes: return 300
        case .denyAfter15Minutes: return 900
        }
    }

    public var canonicalDurationTag: String {
        switch self {
        case .indefinite: return "indefinite"
        case .denyAfter1Minute: return "1m"
        case .denyAfter2Minutes: return "2m"
        case .denyAfter5Minutes: return "5m"
        case .denyAfter15Minutes: return "15m"
        }
    }

    public func localizedTitle(lang: ResolvedLanguage = L10n.current) -> String {
        switch self {
        case .indefinite:
            return L10n.tr("Keep on hold until decided", "Wstrzymuj bez limitu do podjęcia decyzji", lang: lang)
        case .denyAfter1Minute:
            return L10n.tr("Auto-deny & kill after 1 minute", "Odrzuć i zakończ po 1 minucie", lang: lang)
        case .denyAfter2Minutes:
            return L10n.tr("Auto-deny & kill after 2 minutes", "Odrzuć i zakończ po 2 minutach", lang: lang)
        case .denyAfter5Minutes:
            return L10n.tr("Auto-deny & kill after 5 minutes", "Odrzuć i zakończ po 5 minutach", lang: lang)
        case .denyAfter15Minutes:
            return L10n.tr("Auto-deny & kill after 15 minutes", "Odrzuć i zakończ po 15 minutach", lang: lang)
        }
    }
}

public struct OwnerMatcher: Codable, Equatable, Sendable {
    public var allowedBundleIDPrefixes: [String]
    public var allowedTeamIDs: Set<String>
    public var allowedAppleProcessNames: Set<String>
    public var allowedExecutableNames: Set<String>
    /// Normalized executable paths mapped to their verified `CodeSignatureSummary.cdHash` (`40-hex` CDHash or `sha256:<64-hex>`),
    /// enabling locally built/ad-hoc `.app` bundles and user/Homebrew binaries to own Custom Vaults without name-spoofing (`CWE-290`).
    public var pinnedExecutables: [String: String]
    public var requireValidCodeSignatureForApps: Bool

    enum CodingKeys: String, CodingKey {
        case allowedBundleIDPrefixes
        case allowedTeamIDs
        case allowedAppleProcessNames
        case allowedExecutableNames
        case pinnedExecutables
        case requireValidCodeSignatureForApps
    }

    public init(
        allowedBundleIDPrefixes: [String] = [],
        allowedTeamIDs: Set<String> = [],
        allowedAppleProcessNames: Set<String> = [],
        allowedExecutableNames: Set<String> = [],
        pinnedExecutables: [String: String] = [:],
        requireValidCodeSignatureForApps: Bool = true
    ) {
        self.allowedBundleIDPrefixes = allowedBundleIDPrefixes
        self.allowedTeamIDs = allowedTeamIDs
        self.allowedAppleProcessNames = allowedAppleProcessNames
        self.allowedExecutableNames = allowedExecutableNames
        self.pinnedExecutables = pinnedExecutables
        self.requireValidCodeSignatureForApps = requireValidCodeSignatureForApps
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.allowedBundleIDPrefixes = try c.decodeIfPresent([String].self, forKey: .allowedBundleIDPrefixes) ?? []
        self.allowedTeamIDs = try c.decodeIfPresent(Set<String>.self, forKey: .allowedTeamIDs) ?? []
        self.allowedAppleProcessNames = try c.decodeIfPresent(Set<String>.self, forKey: .allowedAppleProcessNames) ?? []
        self.allowedExecutableNames = try c.decodeIfPresent(Set<String>.self, forKey: .allowedExecutableNames) ?? []
        self.pinnedExecutables = try c.decodeIfPresent([String: String].self, forKey: .pinnedExecutables) ?? [:]
        self.requireValidCodeSignatureForApps = try c.decodeIfPresent(Bool.self, forKey: .requireValidCodeSignatureForApps) ?? true
    }

    /// Enforces dot-boundary reverse-DNS prefix matching (`CWE-863`) so `"com.google.Chrome"` matches
    /// `"com.google.Chrome"` and `"com.google.Chrome.helper"`, never `"com.google.ChromeRemoteDesktop"`.
    public func matchesBundleID(_ bundleID: String) -> Bool {
        guard !bundleID.isEmpty else { return false }
        return allowedBundleIDPrefixes.contains { prefix in
            guard !prefix.isEmpty else { return false }
            if bundleID == prefix { return true }
            if prefix.hasSuffix(".") {
                return bundleID.hasPrefix(prefix)
            }
            return bundleID.hasPrefix(prefix + ".")
        }
    }
}

public struct ProtectedVault: Codable, Identifiable, Equatable, Sendable {
    public var id: String
    public var name: String
    public var vendor: String
    public var category: VaultCategory
    public var iconSymbol: String
    public var accentHex: String
    /// Paths relative to user home (`~/...`) or absolute paths (`/Library/...`).
    public var monitoredPaths: [String]
    /// Known `.app` bundle locations on macOS for installation & anti-hijack verification.
    public var appBundlePaths: [String]
    public var ownerMatcher: OwnerMatcher
    public var mode: VaultProtectionMode
    /// Keychain service labels associated with this vault (e.g., "Chrome Safe Storage").
    public var keychainServiceLabels: [String]
    /// Optional opt-in allowing verified Apple Spotlight (`mdworker`/`mds`), Time Machine (`backupd`), and `XProtectRemediator`
    /// directory metadata scans on an ownerless Custom Vault (defaults to `false` so hold-all Custom Vaults remain strict).
    public var allowsSystemMetadataIndexing: Bool?

    public var isAgentWorkspace: Bool {
        category == .agentWorkspace
    }

    var isOwnerlessCustomVault: Bool {
        category == .custom
            && ownerMatcher.allowedExecutableNames.isEmpty
            && ownerMatcher.allowedBundleIDPrefixes.isEmpty
            && ownerMatcher.allowedAppleProcessNames.isEmpty
            && ownerMatcher.pinnedExecutables.isEmpty
    }

    var permitsSystemMetadataIndexing: Bool {
        allowsSystemMetadataIndexing == true || !isOwnerlessCustomVault
    }

    public init(
        id: String,
        name: String,
        vendor: String,
        category: VaultCategory,
        iconSymbol: String,
        accentHex: String,
        monitoredPaths: [String],
        appBundlePaths: [String] = [],
        ownerMatcher: OwnerMatcher,
        mode: VaultProtectionMode = .armedHold,
        keychainServiceLabels: [String] = [],
        allowsSystemMetadataIndexing: Bool? = nil
    ) {
        self.id = id
        self.name = name
        self.vendor = vendor
        self.category = category
        self.iconSymbol = iconSymbol
        self.accentHex = accentHex
        self.monitoredPaths = monitoredPaths
        self.appBundlePaths = appBundlePaths
        self.ownerMatcher = ownerMatcher
        self.mode = mode
        self.keychainServiceLabels = keychainServiceLabels
        self.allowsSystemMetadataIndexing = allowsSystemMetadataIndexing
    }

    public func resolvedPaths(homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path) -> [String] {
        monitoredPaths.map { raw in
            if raw == "~" {
                return homeDirectory
            } else if raw.hasPrefix("~/") {
                return homeDirectory + String(raw.dropFirst(1))
            } else {
                return raw
            }
        }
    }

    public func existingPaths(homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path) -> [String] {
        let fm = FileManager.default
        return resolvedPaths(homeDirectory: homeDirectory).filter { fm.fileExists(atPath: $0) }
    }

    public func isInstalled(homeDirectory: String = FileManager.default.homeDirectoryForCurrentUser.path) -> Bool {
        let fm = FileManager.default
        if appBundlePaths.contains(where: { path in
            let expanded = path.hasPrefix("~/") ? homeDirectory + String(path.dropFirst(1)) : path
            return fm.fileExists(atPath: expanded)
        }) {
            return true
        }
        return !existingPaths(homeDirectory: homeDirectory).isEmpty
    }
}
