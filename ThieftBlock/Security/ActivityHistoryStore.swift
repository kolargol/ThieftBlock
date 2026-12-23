import CryptoKit
import Foundation

struct ActivityHistory: Codable, Sendable {
    var events: [AccessEvent]
    var markers: [ActivityMarker]
    var viewedVaultAlertID: UUID?
    var resolvedIncidentEvents: [UUID: Date]?
    var recoveryChecks: [UUID: Set<String>]?
}

struct ActivityHistoryStore: Sendable {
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
        let attributes: [FileAttributeKey: Any]
        do {
            attributes = try FileManager.default.attributesOfItem(atPath: url.path)
        } catch CocoaError.fileNoSuchFile {
            return nil
        } catch CocoaError.fileReadNoSuchFile {
            return nil
        }
        guard attributes[.type] as? FileAttributeType == .typeRegular,
              attributes[.ownerAccountID] as? UInt32 == getuid() else {
            throw CocoaError(.fileReadNoPermission)
        }
        let sealed = try AES.GCM.SealedBox(combined: Data(contentsOf: url))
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
        try combined.write(to: url, options: .atomic)
    }
}
