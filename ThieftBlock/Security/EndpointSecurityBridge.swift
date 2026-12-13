import Darwin
import EndpointSecurity
import Foundation

public enum EndpointSecurityStatus: Equatable, Sendable {
    case activeKernelAuth
    case entitlementNotPresent
    case rootPrivilegesRequired
    case fullDiskAccessRequired
    case disabled
    case error(String)

    public var displayTitle: String {
        switch self {
        case .activeKernelAuth:
            return "EndpointSecurity Kernel Auth Active"
        case .entitlementNotPresent:
            return "User-Space VNode + libproc Guard Active (ES Entitlement Optional)"
        case .rootPrivilegesRequired:
            return "User-Space Guard Active (Run Daemon as Root for ES Auth)"
        case .fullDiskAccessRequired:
            return "Full Disk Access Needed for ES Client"
        case .disabled:
            return "Paused"
        case .error(let msg):
            return "Fallback Guard Active (\(msg))"
        }
    }

    public func localizedDisplayTitle(lang: ResolvedLanguage = L10n.current) -> String {
        guard lang == .polish else { return displayTitle }
        switch self {
        case .activeKernelAuth:
            return "Autoryzacja jądra EndpointSecurity aktywna"
        case .entitlementNotPresent:
            return "Ochrona VNode + libproc aktywna (uprawnienie ES opcjonalne)"
        case .rootPrivilegesRequired:
            return "Ochrona przestrzeni użytkownika aktywna (ES Auth wymaga root)"
        case .fullDiskAccessRequired:
            return "Klient ES wymaga Pełnego dostępu do dysku"
        case .disabled:
            return "Wstrzymano"
        case .error(let msg):
            return "Aktywna ochrona zastępcza (\(msg))"
        }
    }

    public var isKernelBlockingActive: Bool {
        self == .activeKernelAuth
    }
}

/// Integrates directly with macOS `EndpointSecurity.framework` (`ES_EVENT_TYPE_AUTH_OPEN`).
/// When signed with Apple's `com.apple.developer.endpoint-security.client` entitlement and run as root,
/// this intercepts and denies unauthorized `open()` syscalls in-kernel before a file descriptor is returned.
/// When running as a standard user tray app without Apple's restricted kernel entitlement, it cleanly reports
/// status so `FileAccessMonitor` runs its user-space VNode/FSEvents + `libproc` + `SIGSTOP` engine.
public final class EndpointSecurityBridge: @unchecked Sendable {
    public typealias AuthOpenHandler = @Sendable (_ auditToken: audit_token_t, _ path: String) -> Bool

    private var client: OpaquePointer?
    private let lock = NSLock()
    public private(set) var status: EndpointSecurityStatus = .disabled

    public init() {}

    deinit {
        stop()
    }

    @discardableResult
    public func start(authOpenHandler: @escaping AuthOpenHandler) -> EndpointSecurityStatus {
        lock.lock()
        defer { lock.unlock() }

        if client != nil {
            return status
        }

        var rawClient: OpaquePointer?
        let createResult = es_new_client(&rawClient) { clientPtr, messagePtr in
            let msg = messagePtr.pointee
            let auditToken = msg.process.pointee.audit_token

            switch msg.event_type {
            case ES_EVENT_TYPE_AUTH_OPEN:
                let fileToken = msg.event.open.file.pointee.path
                let path: String
                if fileToken.length > 0, let dataPtr = fileToken.data {
                    path = String(cString: dataPtr)
                } else {
                    path = ""
                }
                let allow = path.isEmpty ? true : authOpenHandler(auditToken, path)
                let authorizedFlags: UInt32 = allow ? 0x7fff_ffff : 0
                _ = es_respond_flags_result(clientPtr, messagePtr, authorizedFlags, false)

            default:
                if msg.action_type == ES_ACTION_TYPE_AUTH {
                    _ = es_respond_auth_result(clientPtr, messagePtr, ES_AUTH_RESULT_ALLOW, false)
                }
            }
        }

        switch createResult {
        case ES_NEW_CLIENT_RESULT_SUCCESS:
            guard let activeClient = rawClient else {
                status = .error("Nil ES client")
                return status
            }
            var events: [es_event_type_t] = [ES_EVENT_TYPE_AUTH_OPEN]
            let subResult = es_subscribe(activeClient, &events, UInt32(events.count))
            if subResult == ES_RETURN_SUCCESS {
                // Mute our own process to avoid recursion
                var selfToken = audit_token_t()
                var count = mach_msg_type_number_t(MemoryLayout<audit_token_t>.size / MemoryLayout<natural_t>.size)
                let kr = withUnsafeMutablePointer(to: &selfToken) { tokenPtr in
                    tokenPtr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { intPtr in
                        task_info(mach_task_self_, task_flavor_t(TASK_AUDIT_TOKEN), intPtr, &count)
                    }
                }
                if kr == KERN_SUCCESS {
                    _ = es_mute_process(activeClient, &selfToken)
                }
                self.client = activeClient
                self.status = .activeKernelAuth
            } else {
                _ = es_delete_client(activeClient)
                self.status = .error("Subscribe failed")
            }

        case ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED:
            self.status = .entitlementNotPresent

        case ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED:
            if geteuid() != 0 {
                self.status = .rootPrivilegesRequired
            } else {
                self.status = .fullDiskAccessRequired
            }

        case ES_NEW_CLIENT_RESULT_ERR_INVALID_ARGUMENT:
            self.status = .error("Invalid argument")

        case ES_NEW_CLIENT_RESULT_ERR_INTERNAL:
            self.status = .error("ES internal error")

        case ES_NEW_CLIENT_RESULT_ERR_TOO_MANY_CLIENTS:
            self.status = .error("Too many ES clients")

        default:
            self.status = .error("ES code \(createResult.rawValue)")
        }

        return self.status
    }

    public func stop() {
        lock.lock()
        defer { lock.unlock() }
        if let activeClient = client {
            _ = es_unsubscribe_all(activeClient)
            _ = es_delete_client(activeClient)
            client = nil
        }
        status = .disabled
    }
}
