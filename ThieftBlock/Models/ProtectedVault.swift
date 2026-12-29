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

public struct OwnerMatcher: Codable, Equatable, Sendable {
    public var allowedBundleIDPrefixes: [String]
    public var allowedTeamIDs: Set<String>
    public var allowedAppleProcessNames: Set<String>
    public var allowedExecutableNames: Set<String>
    public var requireValidCodeSignatureForApps: Bool

    public init(
        allowedBundleIDPrefixes: [String] = [],
        allowedTeamIDs: Set<String> = [],
        allowedAppleProcessNames: Set<String> = [],
        allowedExecutableNames: Set<String> = [],
        requireValidCodeSignatureForApps: Bool = true
    ) {
        self.allowedBundleIDPrefixes = allowedBundleIDPrefixes
        self.allowedTeamIDs = allowedTeamIDs
        self.allowedAppleProcessNames = allowedAppleProcessNames
        self.allowedExecutableNames = allowedExecutableNames
        self.requireValidCodeSignatureForApps = requireValidCodeSignatureForApps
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

    public var isAgentWorkspace: Bool {
        category == .agentWorkspace
    }

    var isOwnerlessCustomVault: Bool {
        category == .custom && ownerMatcher.allowedExecutableNames.isEmpty
            && ownerMatcher.allowedBundleIDPrefixes.isEmpty && ownerMatcher.allowedAppleProcessNames.isEmpty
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
        keychainServiceLabels: [String] = []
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
