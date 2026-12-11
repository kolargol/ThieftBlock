import Foundation

public enum RuleAction: String, Codable, CaseIterable, Sendable {
    case allow = "Allow"
    case deny = "Deny"
}

public enum RuleDuration: String, Codable, CaseIterable, Identifiable, Sendable {
    case once = "Allow Once"
    case fiveMinutes = "5 Minutes"
    case oneHour = "1 Hour"
    case forever = "Always"

    public var id: String { rawValue }

    public func expirationDate(from now: Date = Date()) -> Date? {
        switch self {
        case .once: return now.addingTimeInterval(60)
        case .fiveMinutes: return now.addingTimeInterval(5 * 60)
        case .oneHour: return now.addingTimeInterval(60 * 60)
        case .forever: return nil
        }
    }
}

public struct TrustRule: Codable, Identifiable, Equatable, Sendable {
    public var id: UUID
    public var executablePath: String
    public var processName: String
    public var bundleID: String?
    public var teamID: String?
    public var requireValidSignature: Bool
    /// Specific vault ID, or `nil` for all vaults.
    public var vaultID: String?
    public var action: RuleAction
    public var createdAt: Date
    public var expiresAt: Date?
    public var remainingUses: Int?
    /// Optional PID pin used when resuming a single frozen process ("Allow Once") so subsequent invocations by new PIDs remain protected.
    public var allowedPID: Int32?
    public var note: String?

    public init(
        id: UUID = UUID(),
        executablePath: String,
        processName: String,
        bundleID: String? = nil,
        teamID: String? = nil,
        requireValidSignature: Bool = false,
        vaultID: String? = nil,
        action: RuleAction,
        createdAt: Date = Date(),
        expiresAt: Date? = nil,
        remainingUses: Int? = nil,
        allowedPID: Int32? = nil,
        note: String? = nil
    ) {
        self.id = id
        self.executablePath = executablePath
        self.processName = processName
        self.bundleID = bundleID
        self.teamID = teamID
        self.requireValidSignature = requireValidSignature
        self.vaultID = vaultID
        self.action = action
        self.createdAt = createdAt
        self.expiresAt = expiresAt
        self.remainingUses = remainingUses
        self.allowedPID = allowedPID
        self.note = note
    }

    public func isExpired(at now: Date = Date()) -> Bool {
        if let remaining = remainingUses, remaining <= 0 {
            return true
        }
        if let exp = expiresAt, now >= exp {
            return true
        }
        return false
    }

    public func matches(actor: ProcessInfoRecord, targetVaultID: String, now: Date = Date()) -> Bool {
        guard !isExpired(at: now) else { return false }
        if let pinnedPID = allowedPID, actor.pid != pinnedPID {
            return false
        }
        if let scopedVault = vaultID, scopedVault != targetVaultID {
            return false
        }
        if requireValidSignature && !actor.codeSignature.isValid {
            return false
        }
        if let expectedTeam = teamID, !expectedTeam.isEmpty {
            if actor.codeSignature.teamID != expectedTeam {
                return false
            }
        }
        if let expectedBundle = bundleID, !expectedBundle.isEmpty,
           let actualBundle = actor.codeSignature.bundleID {
            return expectedBundle == actualBundle
        }
        return executablePath == actor.executablePath
    }
}
