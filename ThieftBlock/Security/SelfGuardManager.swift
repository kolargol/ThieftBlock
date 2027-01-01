import AppKit
import Darwin
import Foundation
import LocalAuthentication

public enum SelfGuardDaemonStatus: Equatable, Sendable {
    case disabled
    case transitioning
    case active(monitoredPID: Int32, hasVerifiedBackup: Bool)
    case pausedUntilNextLaunch(hasVerifiedBackup: Bool)
    case degraded(reason: String)

    public var isHealthyActive: Bool {
        if case .active = self { return true }
        return false
    }

    public func localizedBadge(lang: ResolvedLanguage) -> String {
        switch self {
        case .disabled:
            return L10n.tr("OFF", "WYŁ.", lang: lang)
        case .transitioning:
            return L10n.tr("UPDATING…", "AKTUALIZACJA…", lang: lang)
        case .active:
            return L10n.tr("ACTIVE", "AKTYWNA", lang: lang)
        case .pausedUntilNextLaunch:
            return L10n.tr("PAUSED", "WSTRZYMANA", lang: lang)
        case .degraded:
            return L10n.tr("DEGRADED", "OGRANICZONA", lang: lang)
        }
    }

    public func localizedSummary(lang: ResolvedLanguage) -> String {
        switch self {
        case .disabled:
            return L10n.tr(
                "Enabling the watchdog requires administrator approval. Quitting from the menu requires Touch ID or your macOS password.",
                "Włączenie strażnika wymaga zgody administratora. Zamknięcie z menu wymaga Touch ID lub hasła macOS.",
                lang: lang
            )
        case .transitioning:
            return L10n.tr(
                "Applying privileged Self-Guard watchdog configuration…",
                "Stosowanie konfiguracji uprzywilejowanego strażnika Self-Guard…",
                lang: lang
            )
        case .active(let pid, let hasBackup):
            let backupText = hasBackup
                ? L10n.tr("root backup verified", "kopia root zweryfikowana", lang: lang)
                : L10n.tr("backup pending", "kopia w toku", lang: lang)
            return L10n.tr(
                "The watchdog is monitoring ThieftBlock (PID \(pid), \(backupText)).",
                "Strażnik monitoruje ThieftBlock (PID \(pid), \(backupText)).",
                lang: lang
            )
        case .pausedUntilNextLaunch:
            return L10n.tr(
                "Paused until ThieftBlock is reopened or next macOS login.",
                "Wstrzymano do ponownego uruchomienia ThieftBlock lub kolejnego logowania.",
                lang: lang
            )
        case .degraded(let reason):
            return reason
        }
    }
}

public enum SelfGuardError: LocalizedError, Equatable, Sendable {
    case userCancelled
    case helperBinaryMissing(String)
    case helperSignatureInvalid(String)
    case bundlePathNotPermanent(String)
    case authenticationFailed(String)
    case privilegedOperationFailed(String)
    case daemonCommunicationFailed

    public var errorDescription: String? {
        localizedMessage(lang: L10n.current)
    }

    public func localizedMessage(lang: ResolvedLanguage) -> String {
        switch self {
        case .userCancelled:
            return L10n.tr("Authentication was cancelled.", "Uwierzytelnianie zostało anulowane.", lang: lang)
        case .helperBinaryMissing(let path):
            return L10n.tr(
                "Self-Guard helper executable was not found at \(path).",
                "Nie znaleziono pliku pomocniczego Self-Guard w \(path).",
                lang: lang
            )
        case .helperSignatureInvalid(let path):
            return L10n.tr(
                "Self-Guard helper executable failed signature check (\(path)).",
                "Plik pomocniczy Self-Guard nie przeszedł weryfikacji podpisu (\(path)).",
                lang: lang
            )
        case .bundlePathNotPermanent(let path):
            return L10n.tr(
                "Move ThieftBlock.app out of temporary/DMG storage (e.g. to /Applications) before enabling Self-Guard (\(path)).",
                "Przenieś ThieftBlock.app poza katalog tymczasowy lub obraz DMG (np. do /Applications) przed włączeniem Self-Guard (\(path)).",
                lang: lang
            )
        case .authenticationFailed(let msg):
            return L10n.tr(
                "Touch ID / password verification failed: \(msg)",
                "Weryfikacja Touch ID / hasła nie powiodła się: \(msg)",
                lang: lang
            )
        case .privilegedOperationFailed(let msg):
            return L10n.tr(
                "Could not configure Self-Guard root daemon: \(msg)",
                "Nie udało się skonfigurować demona root Self-Guard: \(msg)",
                lang: lang
            )
        case .daemonCommunicationFailed:
            return L10n.tr(
                "Self-Guard daemon did not respond over its UNIX socket.",
                "Demon Self-Guard nie odpowiedział przez gniazdo UNIX.",
                lang: lang
            )
        }
    }
}

public enum SelfGuardTamperKind: Equatable, Sendable {
    case posixSignal(String)
    case externalAppleEventQuit(senderPID: Int32?)
    case syntheticUIInteraction(action: String, senderPID: Int32?)
    case unexpectedTerminationRecovery(previousPID: Int32, summary: String, restoredFromBackup: Bool)
    case externalSigstopUnfrozen(count: Int)
}

public enum AppleEventQuitVerdict: Equatable, Sendable {
    case allowSystemLogoutOrShutdown
    case inProcessQuitRequest
    case blockExternalQuit(senderPID: Int32?)
}

/// Manages Self-Guard in-process anti-termination shields (`SIGTERM`/`SIGINT`/`SIGHUP`/`SIGQUIT`, `PT_DENY_ATTACH`,
/// external `kAEQuitApplication` blocking, `AXPress`/`CGEventPost` physical-HID verification, and `LocalAuthentication`
/// Touch ID gating) as well as authenticated IPC with the `thieftblock-guardd` root watchdog.
public final class SelfGuardManager: @unchecked Sendable {
    // AppleEvent FourCC constants (`AERegistry.h` / `AEDataModel.h`)
    public static let aeCoreEventClass: AEEventClass = 0x6165_7674      // 'aevt'
    public static let aeQuitApplicationID: AEEventID = 0x7175_6974      // 'quit'
    private static let keySenderPIDAttrCode: AEKeyword = 0x7370_6964    // 'spid'
    private static let keyAuditTokenAttrCode: AEKeyword = 0x746F_6B6E   // 'tokn'
    private static let keyQuitReasonCode: AEKeyword = 0x7768_793F       // 'why?'
    private static let reasonQuitAll: OSType = 0x7175_6961              // 'quia' (kAEQuitAll)
    private static let reasonShutDown: OSType = 0x7368_7574             // 'shut' (kAEShutDown)
    private static let reasonRestart: OSType = 0x7265_7374              // 'rest' (kAERestart)
    private static let reasonLogOut: OSType = 0x6C6F_676F               // 'logo' (kAELogOut)
    private static let reasonReallyLogOut: OSType = 0x726C_676F         // 'rlgo' (kAEReallyLogOut)
    private static let reasonShowRestart: OSType = 0x7272_7374          // 'rrst' (kAEShowRestartDialog)
    private static let reasonShowShutdown: OSType = 0x7273_6864         // 'rshd' (kAEShowShutdownDialog)
    public static let errEventNotPermitted: Int32 = -1743               // errAEEventNotPermitted

    public typealias OwnerAuthenticator = @Sendable (String) async -> Result<Void, SelfGuardError>
    public typealias PrivilegedCommandRunner = @Sendable ([String]) -> Result<Void, SelfGuardError>

    private let socketPath: String
    private let daemonPlistPath: String
    private let ownerAuthenticator: OwnerAuthenticator
    private let privilegedRunner: PrivilegedCommandRunner

    private let lock = NSLock()
    private let shieldQueue = DispatchQueue(label: "pro.thieftblock.selfguard.shields")
    private let ipcQueue = DispatchQueue(label: "pro.thieftblock.selfguard.ipc", qos: .utility)
    private var signalSources: [Int32: DispatchSourceSignal] = [:]
    private var lastSignalLogByNumber: [Int32: Date] = [:]
    private var didApplyDenyAttach = false
    private var inProcessShieldsActive = false

    private static let hidTrackerLock = NSLock()
    private static var localEventMonitorToken: Any?
    private static var menuBeginTrackingObserver: NSObjectProtocol?
    private static var menuEndTrackingObserver: NSObjectProtocol?
    private static var lastPhysicalHIDUptime: TimeInterval = -1000
    private static var lastSyntheticEvent: (pid: Int32, uptime: TimeInterval)?
    private static var appKitMenuTrackingDepth: Int = 0
    private static var explicitMenuSessionActive: Bool = false
    private static var verifiedMenuOpenedUptime: TimeInterval?
    private static var verifiedMenuEndedUptime: TimeInterval?

    public var onTamperDetected: (@Sendable (SelfGuardTamperKind) -> Void)?

    public init(
        socketPath: String = SelfGuardProtocol.productionSocketPath,
        daemonPlistPath: String = SelfGuardProtocol.daemonPlistPath,
        ownerAuthenticator: OwnerAuthenticator? = nil,
        privilegedRunner: PrivilegedCommandRunner? = nil
    ) {
        self.socketPath = socketPath
        self.daemonPlistPath = daemonPlistPath
        self.ownerAuthenticator = ownerAuthenticator ?? Self.defaultDeviceOwnerAuthenticator
        self.privilegedRunner = privilegedRunner ?? Self.defaultPrivilegedRunner
    }

    deinit {
        deactivateInProcessShields()
    }

    // MARK: - Physical HID Event Provenance (`AXPress` & `CGEventPost` Defense)

    /// Verifies that a security-sensitive UI click originated from genuine hardware HID input (`eventSourceUnixProcessID == 0`)
    /// rather than Accessibility automation (`AXUIElementPerformAction` where `currentEvent == nil`) or synthetic `CGEventPost`
    /// clicks/keystrokes (where WindowServer stamps the posting user-space process's non-zero UNIX PID).
    /// Supports native Carbon/AppKit `NSMenu` callbacks (`allowVerifiedMenuSession`) ONLY while an `NSMenu` opened by a
    /// genuine physical HID event is actively tracking (or dispatching its selected item action on the same turn).
    public static func verifyPhysicalUserEvent(
        _ event: NSEvent?,
        allowVerifiedMenuSession: Bool = false,
        nowUptime: TimeInterval = ProcessInfo.processInfo.systemUptime
    ) -> (authentic: Bool, syntheticSenderPID: Int32?) {
        if let event {
            if let cgEvent = event.cgEvent {
                let senderPID = Int32(cgEvent.getIntegerValueField(.eventSourceUnixProcessID))
                if senderPID != 0 {
                    recordSyntheticHIDEvent(pid: senderPID, uptime: nowUptime)
                    return (false, senderPID)
                }
                switch event.type {
                case .leftMouseDown, .leftMouseUp, .rightMouseDown, .rightMouseUp, .otherMouseDown, .otherMouseUp, .keyDown, .keyUp:
                    recordAuthenticPhysicalHIDEvent(uptime: nowUptime, consumeMenuSession: allowVerifiedMenuSession)
                    return (true, nil)
                default:
                    break
                }
            }

            // Native AppKit/Carbon `NSMenu` item selection often delivers `.systemDefined` / `.appKitDefined`
            // immediately after the human's physical mouse click opened and selected from the menu.
            if allowVerifiedMenuSession || event.type == .systemDefined || event.type == .appKitDefined {
                return evaluateRecentPhysicalMenuSession(nowUptime: nowUptime)
            }
            return (false, nil)
        }

        if allowVerifiedMenuSession {
            return evaluateRecentPhysicalMenuSession(nowUptime: nowUptime)
        }
        return (false, nil)
    }

    @discardableResult
    public static func beginVerifiedMenuSession(_ event: NSEvent?) -> Bool {
        let nowUptime = ProcessInfo.processInfo.systemUptime
        let check = verifyPhysicalUserEvent(event, allowVerifiedMenuSession: false, nowUptime: nowUptime)
        hidTrackerLock.lock()
        if check.authentic {
            explicitMenuSessionActive = true
            verifiedMenuOpenedUptime = nowUptime
            verifiedMenuEndedUptime = nil
            lastPhysicalHIDUptime = -1000
        } else {
            explicitMenuSessionActive = false
            verifiedMenuOpenedUptime = nil
            verifiedMenuEndedUptime = nil
        }
        hidTrackerLock.unlock()
        return check.authentic
    }

    public static func endVerifiedMenuSession() {
        hidTrackerLock.lock()
        explicitMenuSessionActive = false
        appKitMenuTrackingDepth = 0
        verifiedMenuOpenedUptime = nil
        verifiedMenuEndedUptime = nil
        hidTrackerLock.unlock()
    }

    public static func recordVerifiedMenuOpenEvent(_ event: NSEvent?) -> Bool {
        beginVerifiedMenuSession(event)
    }

    static func handleMenuDidBeginTracking(
        nowUptime: TimeInterval = ProcessInfo.processInfo.systemUptime,
        currentEvent: NSEvent? = nil
    ) {
        var directPhysical = false
        if let currentEvent, let cgEvent = currentEvent.cgEvent {
            let senderPID = Int32(cgEvent.getIntegerValueField(.eventSourceUnixProcessID))
            if senderPID != 0 {
                recordSyntheticHIDEvent(pid: senderPID, uptime: nowUptime)
                hidTrackerLock.lock()
                appKitMenuTrackingDepth += 1
                verifiedMenuOpenedUptime = nil
                verifiedMenuEndedUptime = nil
                hidTrackerLock.unlock()
                return
            }
            switch currentEvent.type {
            case .leftMouseDown, .leftMouseUp, .rightMouseDown, .rightMouseUp, .otherMouseDown, .otherMouseUp, .keyDown, .keyUp:
                directPhysical = true
            default:
                break
            }
        }

        hidTrackerLock.lock()
        let wasIdle = (appKitMenuTrackingDepth == 0) && !explicitMenuSessionActive
        appKitMenuTrackingDepth += 1
        let noRecentSynth = lastSyntheticEvent.map { (nowUptime - $0.uptime) >= 3.0 } ?? true
        if wasIdle {
            if noRecentSynth && (directPhysical || (nowUptime - lastPhysicalHIDUptime) <= 0.5) {
                verifiedMenuOpenedUptime = nowUptime
                verifiedMenuEndedUptime = nil
                lastPhysicalHIDUptime = -1000
            } else {
                verifiedMenuOpenedUptime = nil
                verifiedMenuEndedUptime = nil
            }
        }
        hidTrackerLock.unlock()
    }

    static func handleMenuDidEndTracking(nowUptime: TimeInterval = ProcessInfo.processInfo.systemUptime) {
        hidTrackerLock.lock()
        if appKitMenuTrackingDepth > 0 {
            appKitMenuTrackingDepth -= 1
        }
        if appKitMenuTrackingDepth == 0 && !explicitMenuSessionActive {
            if verifiedMenuOpenedUptime != nil {
                verifiedMenuEndedUptime = nowUptime
            } else {
                verifiedMenuEndedUptime = nil
            }
        }
        hidTrackerLock.unlock()
    }

    private static func recordAuthenticPhysicalHIDEvent(uptime: TimeInterval, consumeMenuSession: Bool = false) {
        hidTrackerLock.lock()
        lastPhysicalHIDUptime = uptime
        verifiedMenuEndedUptime = nil
        if consumeMenuSession {
            verifiedMenuOpenedUptime = nil
        }
        hidTrackerLock.unlock()
    }

    private static func recordSyntheticHIDEvent(pid: Int32, uptime: TimeInterval) {
        hidTrackerLock.lock()
        lastSyntheticEvent = (pid, uptime)
        verifiedMenuOpenedUptime = nil
        verifiedMenuEndedUptime = nil
        hidTrackerLock.unlock()
    }

    #if DEBUG
    static func resetHIDTrackingForTesting() {
        hidTrackerLock.lock()
        lastPhysicalHIDUptime = -1000
        lastSyntheticEvent = nil
        appKitMenuTrackingDepth = 0
        explicitMenuSessionActive = false
        verifiedMenuOpenedUptime = nil
        verifiedMenuEndedUptime = nil
        hidTrackerLock.unlock()
    }

    static func simulatePhysicalHIDClickForTesting(uptime: TimeInterval) {
        recordAuthenticPhysicalHIDEvent(uptime: uptime)
    }
    #endif

    private static func evaluateRecentPhysicalMenuSession(nowUptime: TimeInterval) -> (authentic: Bool, syntheticSenderPID: Int32?) {
        hidTrackerLock.lock()
        defer { hidTrackerLock.unlock() }

        if let synth = lastSyntheticEvent, (nowUptime - synth.uptime) < 3.0 {
            verifiedMenuOpenedUptime = nil
            verifiedMenuEndedUptime = nil
            return (false, synth.pid)
        }
        guard let openedAt = verifiedMenuOpenedUptime else {
            return (false, nil)
        }
        // Bound open menu tracking session lifetime (60s max while actively open)
        guard (nowUptime - openedAt) <= 60.0 else {
            verifiedMenuOpenedUptime = nil
            verifiedMenuEndedUptime = nil
            return (false, nil)
        }
        let isActivelyTracking = (appKitMenuTrackingDepth > 0) || explicitMenuSessionActive
        if isActivelyTracking {
            verifiedMenuOpenedUptime = nil
            verifiedMenuEndedUptime = nil
            return (true, nil)
        }
        // Allow same-turn AppKit/SwiftUI menu action dispatch immediately following `NSMenu.didEndTrackingNotification`
        if let endedAt = verifiedMenuEndedUptime, (nowUptime - endedAt) >= 0, (nowUptime - endedAt) <= 0.25 {
            verifiedMenuOpenedUptime = nil
            verifiedMenuEndedUptime = nil
            return (true, nil)
        }
        verifiedMenuOpenedUptime = nil
        verifiedMenuEndedUptime = nil
        return (false, nil)
    }

    private static func ensureLocalHIDMonitorInstalledOnMainIfAvailable() {
        guard !AppRuntime.isXCTestHost else { return }
        let installBlock = {
            hidTrackerLock.lock()
            let alreadyInstalled = (localEventMonitorToken != nil)
            hidTrackerLock.unlock()
            guard !alreadyInstalled else { return }

            let mask: NSEvent.EventTypeMask = [
                .leftMouseDown, .leftMouseUp, .rightMouseDown, .rightMouseUp, .otherMouseDown, .otherMouseUp, .keyDown
            ]
            let token = NSEvent.addLocalMonitorForEvents(matching: mask) { event in
                if let cg = event.cgEvent {
                    let pid = Int32(cg.getIntegerValueField(.eventSourceUnixProcessID))
                    let up = ProcessInfo.processInfo.systemUptime
                    if pid == 0 {
                        recordAuthenticPhysicalHIDEvent(uptime: up)
                    } else {
                        recordSyntheticHIDEvent(pid: pid, uptime: up)
                    }
                }
                return event
            }
            let beginObs = NotificationCenter.default.addObserver(
                forName: NSMenu.didBeginTrackingNotification,
                object: nil,
                queue: .main
            ) { _ in
                Self.handleMenuDidBeginTracking(
                    nowUptime: ProcessInfo.processInfo.systemUptime,
                    currentEvent: NSApp.currentEvent
                )
            }
            let endObs = NotificationCenter.default.addObserver(
                forName: NSMenu.didEndTrackingNotification,
                object: nil,
                queue: .main
            ) { _ in
                Self.handleMenuDidEndTracking(nowUptime: ProcessInfo.processInfo.systemUptime)
            }
            hidTrackerLock.lock()
            localEventMonitorToken = token
            menuBeginTrackingObserver = beginObs
            menuEndTrackingObserver = endObs
            hidTrackerLock.unlock()
        }
        if Thread.isMainThread {
            installBlock()
        } else {
            DispatchQueue.main.async(execute: installBlock)
        }
    }

    // MARK: - AppleEvent `kAEQuitApplication` Evaluation

    /// Distinguishes genuine macOS session logout/restart/shutdown (`loginwindow`) from external `osascript` /
    /// `NSRunningApplication.terminate()` attempts to quit ThieftBlock. Fails closed whenever sender PID is missing or unverified.
    public static func evaluateQuitAppleEvent(
        _ event: NSAppleEventDescriptor,
        selfPID: Int32 = getpid(),
        senderPIDOverride: Int32? = nil,
        executablePathLookup: (Int32) -> String? = ProcessInspector.executablePath(for:),
        signatureLookup: (Int32, String) -> CodeSignatureSummary = { pid, path in
            CodeSignatureInspector.shared.inspectLiveProcess(pid: pid, executablePath: path)
        }
    ) -> AppleEventQuitVerdict {
        let senderPID = senderPIDOverride ?? extractSenderPID(from: event)
        if let pid = senderPID, pid == selfPID {
            return .inProcessQuitRequest
        }

        let quitReason = event.paramDescriptor(forKeyword: keyQuitReasonCode)?.typeCodeValue ?? 0
        let isLogoutOrShutdownReason = (
            quitReason == reasonQuitAll
            || quitReason == reasonShutDown
            || quitReason == reasonRestart
            || quitReason == reasonLogOut
            || quitReason == reasonReallyLogOut
            || quitReason == reasonShowRestart
            || quitReason == reasonShowShutdown
        )

        if isLogoutOrShutdownReason,
           let pid = senderPID,
           pid > 1,
           let execPath = executablePathLookup(pid),
           execPath == "/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow" {
            let sig = signatureLookup(pid, execPath)
            if sig.isSigned && sig.isValid && !sig.isAdHoc && sig.isApplePlatformBinary {
                return .allowSystemLogoutOrShutdown
            }
        }

        return .blockExternalQuit(senderPID: senderPID)
    }

    private static func extractSenderPID(from event: NSAppleEventDescriptor) -> Int32? {
        if let tokenDesc = event.attributeDescriptor(forKeyword: keyAuditTokenAttrCode) {
            let data = tokenDesc.data
            if data.count == MemoryLayout<audit_token_t>.size {
                let token = data.withUnsafeBytes { $0.load(as: audit_token_t.self) }
                let pid = Int32(bitPattern: token.val.5)
                if pid > 0 { return pid }
            }
        }
        if let pidDesc = event.attributeDescriptor(forKeyword: keySenderPIDAttrCode) {
            let pid = pidDesc.int32Value
            if pid > 0 { return pid }
        }
        return nil
    }

    // MARK: - Touch ID / macOS Password Gate (`LocalAuthentication`)

    public func authenticateDeviceOwner(reason: String) async -> Result<Void, SelfGuardError> {
        await ownerAuthenticator(reason)
    }

    private static let defaultDeviceOwnerAuthenticator: OwnerAuthenticator = { reason in
        await withCheckedContinuation { continuation in
            let context = LAContext()
            context.localizedFallbackTitle = L10n.tr("Use Password…", "Użyj hasła…")
            var authError: NSError?
            guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &authError) else {
                let msg = authError?.localizedDescription ?? "Device owner authentication unavailable."
                continuation.resume(returning: .failure(.authenticationFailed(msg)))
                return
            }
            context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, error in
                if success {
                    continuation.resume(returning: .success(()))
                } else if let laErr = error as? LAError,
                          laErr.code == .userCancel || laErr.code == .systemCancel || laErr.code == .appCancel {
                    continuation.resume(returning: .failure(.userCancelled))
                } else {
                    let msg = error?.localizedDescription ?? "Authentication rejected."
                    continuation.resume(returning: .failure(.authenticationFailed(msg)))
                }
            }
        }
    }

    // MARK: - In-Process POSIX Signal & Anti-Debug Shields

    public func activateInProcessShields() {
        lock.lock()
        defer { lock.unlock() }
        guard !inProcessShieldsActive else { return }
        inProcessShieldsActive = true

        // Intercept all 14 catchable POSIX termination and job-control stop signals (`CWE-693`)
        // so `kill`, `killall`, `kill -USR1`, `kill -ALRM`, and `kill -TSTP` cannot terminate or freeze ThieftBlock.
        let guardedSignals: [(Int32, String)] = [
            (SIGTERM, "SIGTERM"),
            (SIGINT, "SIGINT"),
            (SIGHUP, "SIGHUP"),
            (SIGQUIT, "SIGQUIT"),
            (SIGUSR1, "SIGUSR1"),
            (SIGUSR2, "SIGUSR2"),
            (SIGALRM, "SIGALRM"),
            (SIGVTALRM, "SIGVTALRM"),
            (SIGPROF, "SIGPROF"),
            (SIGXCPU, "SIGXCPU"),
            (SIGXFSZ, "SIGXFSZ"),
            (SIGTSTP, "SIGTSTP"),
            (SIGTTIN, "SIGTTIN"),
            (SIGTTOU, "SIGTTOU")
        ]

        for (sigNum, sigName) in guardedSignals {
            signal(sigNum, SIG_IGN)
            let src = DispatchSource.makeSignalSource(signal: sigNum, queue: shieldQueue)
            src.setEventHandler { [weak self] in
                self?.handleInterceptedSignal(sigNum: sigNum, sigName: sigName)
            }
            signalSources[sigNum] = src
            src.resume()
        }

        Self.ensureLocalHIDMonitorInstalledOnMainIfAvailable()
        applyDenyAttachIfAppropriateLocked()
    }

    public func deactivateInProcessShields() {
        lock.lock()
        guard inProcessShieldsActive else {
            lock.unlock()
            return
        }
        inProcessShieldsActive = false
        let sources = Array(signalSources.values)
        let sigNums = Array(signalSources.keys)
        signalSources.removeAll()
        lock.unlock()

        for src in sources {
            src.cancel()
        }
        for sigNum in sigNums {
            signal(sigNum, SIG_DFL)
        }
    }

    public var areInProcessShieldsActive: Bool {
        lock.lock()
        defer { lock.unlock() }
        return inProcessShieldsActive
    }

    private func handleInterceptedSignal(sigNum: Int32, sigName: String) {
        let now = Date()
        var shouldEmit = false
        lock.lock()
        if let prev = lastSignalLogByNumber[sigNum], now.timeIntervalSince(prev) < 5.0 {
            shouldEmit = false
        } else {
            lastSignalLogByNumber[sigNum] = now
            shouldEmit = true
        }
        let callback = onTamperDetected
        lock.unlock()

        if shouldEmit {
            callback?(.posixSignal(sigName))
        }
    }

    private func applyDenyAttachIfAppropriateLocked() {
        guard !didApplyDenyAttach else { return }
        // Never invoke PT_DENY_ATTACH inside XCTest or when an Xcode development debugger is already attached
        guard !AppRuntime.isXCTestHost,
              !Self.isProcessCurrentlyTraced() else {
            return
        }
        typealias PtraceFn = @convention(c) (CInt, pid_t, caddr_t?, CInt) -> CInt
        let ptDenyAttach: CInt = 31
        if let sym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "ptrace") {
            let fn = unsafeBitCast(sym, to: PtraceFn.self)
            _ = fn(ptDenyAttach, 0, nil, 0)
            didApplyDenyAttach = true
        }
    }

    private static func isProcessCurrentlyTraced() -> Bool {
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.size
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        guard sysctl(&mib, 4, &info, &size, nil, 0) == 0 else { return false }
        return (info.kp_proc.p_flag & P_TRACED) != 0
    }

    // MARK: - Privileged Root Watchdog Install / Uninstall & UNIX Socket IPC

    public var isDaemonPlistInstalled: Bool {
        FileManager.default.fileExists(atPath: daemonPlistPath)
    }

    public func installPrivilegedDaemon(
        appBundleURL: URL = Bundle.main.bundleURL,
        helperExecutableURL: URL? = nil,
        consoleUID: uid_t = getuid()
    ) -> Result<Void, SelfGuardError> {
        let resolvedBundleURL = AutoUpdateManager.resolveUntranslocatedBundleURL(appBundleURL).standardizedFileURL
        var realBundleBuf = [CChar](repeating: 0, count: Int(PATH_MAX))
        let bundlePath = Darwin.realpath(resolvedBundleURL.path, &realBundleBuf) != nil
            ? String(cString: realBundleBuf)
            : resolvedBundleURL.path
        guard bundlePath.hasSuffix(".app"),
              !bundlePath.contains("/.Trash/"),
              !bundlePath.hasPrefix("/Volumes/"),
              !bundlePath.hasPrefix("/tmp/"),
              !bundlePath.hasPrefix("/private/tmp/"),
              !bundlePath.hasPrefix("/var/tmp/"),
              !bundlePath.hasPrefix("/private/var/tmp/") else {
            return .failure(.bundlePathNotPermanent(bundlePath))
        }

        let helperURL = helperExecutableURL
            ?? resolvedBundleURL
                .appendingPathComponent("Contents", isDirectory: true)
                .appendingPathComponent("MacOS", isDirectory: true)
                .appendingPathComponent(SelfGuardProtocol.embeddedHelperExecutableName, isDirectory: false)
        let helperPath = helperURL.path
        guard FileManager.default.isExecutableFile(atPath: helperPath) else {
            return .failure(.helperBinaryMissing(helperPath))
        }

        let sig = CodeSignatureInspector.shared.inspect(executableOrBundlePath: helperPath)
        #if !DEBUG
        guard sig.isSigned && sig.isValid && !sig.isAdHoc && sig.teamID == SelfGuardProtocol.expectedTeamID else {
            return .failure(.helperSignatureInvalid(helperPath))
        }
        #else
        if sig.isSigned && !sig.isValid {
            return .failure(.helperSignatureInvalid(helperPath))
        }
        #endif

        return privilegedRunner([
            helperPath,
            "--install-daemon",
            "--app-bundle", bundlePath,
            "--console-uid", "\(consoleUID)"
        ])
    }

    public func uninstallPrivilegedDaemon(
        appBundleURL: URL = Bundle.main.bundleURL,
        helperExecutableURL: URL? = nil
    ) -> Result<Void, SelfGuardError> {
        let fm = FileManager.default
        let installedHelper = SelfGuardProtocol.installedDaemonBinaryPath
        let resolvedBundleURL = AutoUpdateManager.resolveUntranslocatedBundleURL(appBundleURL).standardizedFileURL
        let fallbackHelper = (helperExecutableURL
            ?? resolvedBundleURL
                .appendingPathComponent("Contents", isDirectory: true)
                .appendingPathComponent("MacOS", isDirectory: true)
                .appendingPathComponent(SelfGuardProtocol.embeddedHelperExecutableName, isDirectory: false)).path

        let targetHelper: String
        if fm.isExecutableFile(atPath: installedHelper) {
            targetHelper = installedHelper
        } else if fm.isExecutableFile(atPath: fallbackHelper) {
            targetHelper = fallbackHelper
        } else {
            return .failure(.helperBinaryMissing(installedHelper))
        }

        return privilegedRunner([targetHelper, "--uninstall-daemon"])
    }

    public func registerActiveInstance(appBundlePath: String = Bundle.main.bundleURL.path) -> SelfGuardProtocol.IPCResponse? {
        sendIPCRequest(SelfGuardProtocol.IPCRequest(command: .register, appPath: appBundlePath))
    }

    @discardableResult
    public func acknowledgeUnexpectedExit() -> Bool {
        sendIPCRequest(SelfGuardProtocol.IPCRequest(command: .ackUnexpectedExit))?.ok == true
    }

    public func prepareAuthorizedQuit() -> Bool {
        sendIPCRequest(SelfGuardProtocol.IPCRequest(command: .prepareQuit))?.ok == true
    }

    public func prepareVerifiedUpdate() -> Bool {
        sendIPCRequest(SelfGuardProtocol.IPCRequest(command: .prepareUpdate))?.ok == true
    }

    public func queryDaemonStatus(selfGuardEnabled: Bool, lang: ResolvedLanguage = L10n.current) -> SelfGuardDaemonStatus {
        guard selfGuardEnabled else {
            return .disabled
        }
        var statusResponse = sendIPCRequest(SelfGuardProtocol.IPCRequest(command: .status))
        if statusResponse == nil && isDaemonPlistInstalled {
            // Absorb brief (~50 ms) launchd KeepAlive respawn window during zero-prompt daemon binary self-upgrade
            for _ in 0..<2 where statusResponse == nil {
                usleep(100_000)
                statusResponse = sendIPCRequest(SelfGuardProtocol.IPCRequest(command: .status))
            }
        }
        guard let resp = statusResponse, resp.ok else {
            if !isDaemonPlistInstalled {
                return .degraded(
                    reason: L10n.tr(
                        "Self-Guard root daemon is not installed. Click Repair to reinstall the LaunchDaemon.",
                        "Demon root Self-Guard nie jest zainstalowany. Kliknij Napraw, aby zainstalować usługę ponownie.",
                        lang: lang
                    )
                )
            }
            return .degraded(
                reason: L10n.tr(
                    "Self-Guard root daemon is not responding. Click Repair to restart the guardian service.",
                    "Demon root Self-Guard nie odpowiada. Kliknij Napraw, aby uruchomić usługę ponownie.",
                    lang: lang
                )
            )
        }
        return Self.health(for: resp, expectedPID: getpid(), lang: lang)
    }

    public func queryDaemonStatusAsync(
        selfGuardEnabled: Bool,
        lang: ResolvedLanguage = L10n.current
    ) async -> SelfGuardDaemonStatus {
        guard selfGuardEnabled else {
            return .disabled
        }
        return await withCheckedContinuation { continuation in
            ipcQueue.async { [self] in
                continuation.resume(returning: self.queryDaemonStatus(selfGuardEnabled: true, lang: lang))
            }
        }
    }

    /// Queries the Self-Guard root watchdog entirely off `@MainActor` (`CWE-400`), returning both the current
    /// health status and any unacknowledged `SIGSTOP` unfreeze counter observed since the last check.
    func pollDaemonStatusAndTamperCountersAsync(
        selfGuardEnabled: Bool,
        lang: ResolvedLanguage = L10n.current
    ) async -> (status: SelfGuardDaemonStatus, unfrozenStopAttempts: Int) {
        guard selfGuardEnabled else {
            return (.disabled, 0)
        }
        return await withCheckedContinuation { continuation in
            ipcQueue.async { [self] in
                var unfrozenStops = 0
                if let resp = self.sendIPCRequest(SelfGuardProtocol.IPCRequest(command: .status)),
                   resp.ok {
                    if resp.lastUnexpectedExit == nil && resp.unfrozenStopAttempts > 0 {
                        _ = self.acknowledgeUnexpectedExit()
                        unfrozenStops = resp.unfrozenStopAttempts
                    }
                    let computed = Self.health(for: resp, expectedPID: getpid(), lang: lang)
                    continuation.resume(returning: (computed, unfrozenStops))
                    return
                }
                let fallback = self.queryDaemonStatus(selfGuardEnabled: true, lang: lang)
                continuation.resume(returning: (fallback, 0))
            }
        }
    }

    static func health(for resp: SelfGuardProtocol.IPCResponse, expectedPID: pid_t,
                       lang: ResolvedLanguage = L10n.current) -> SelfGuardDaemonStatus {
        if resp.pausedUntilNextLaunch && resp.ok {
            return .pausedUntilNextLaunch(hasVerifiedBackup: resp.hasVerifiedBackup)
        }
        guard resp.ok, resp.monitoring, expectedPID > 1, resp.monitoredPID == expectedPID else {
            return .degraded(reason: L10n.tr(
                "The watchdog is not monitoring this instance. Click Repair.",
                "Strażnik nie monitoruje tej instancji. Kliknij Napraw.", lang: lang))
        }
        if let failure = resp.error, failure != "helper_upgrade_failed" {
            return .degraded(reason: L10n.tr(
                "Watchdog recovery is incomplete. Click Repair.",
                "Odzyskiwanie ochrony nie zostało zakończone. Kliknij Napraw.", lang: lang))
        }
        guard resp.error == nil else {
            return .degraded(reason: L10n.tr(
                "The watchdog update failed. Click Repair.",
                "Aktualizacja strażnika nie powiodła się. Kliknij Napraw.", lang: lang))
        }
        guard resp.hasVerifiedBackup else {
            return .degraded(reason: L10n.tr(
                "Self-Guard could not verify its backup. Click Repair.",
                "Self-Guard nie może zweryfikować kopii zapasowej. Kliknij Napraw.", lang: lang))
        }
        return .active(monitoredPID: expectedPID, hasVerifiedBackup: true)
    }

    func registerAndCheckHealth(appBundlePath: String) async -> SelfGuardDaemonStatus {
        for _ in 0..<20 {
            let resp: SelfGuardProtocol.IPCResponse? = await withCheckedContinuation { continuation in
                ipcQueue.async { [self] in
                    continuation.resume(returning: self.registerActiveInstance(appBundlePath: appBundlePath))
                }
            }
            if let resp, resp.ok {
                return Self.health(for: resp, expectedPID: getpid())
            }
            try? await Task.sleep(nanoseconds: 120_000_000)
        }
        return await queryDaemonStatusAsync(selfGuardEnabled: true)
    }

    public func sendIPCRequest(_ request: SelfGuardProtocol.IPCRequest) -> SelfGuardProtocol.IPCResponse? {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)

        var noSigPipe: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
        var tv = timeval(tv_sec: 1, tv_usec: 500_000)
        _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let maxSunPath = MemoryLayout.size(ofValue: addr.sun_path)
        let utf8 = Array(socketPath.utf8)
        guard !utf8.isEmpty && utf8.count < maxSunPath else {
            return nil
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { rawBuf in
            for idx in 0..<utf8.count {
                rawBuf[idx] = utf8[idx]
            }
            rawBuf[utf8.count] = 0
        }

        let connectRes = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                connect(fd, sa, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard connectRes == 0 else { return nil }

        guard var payload = try? JSONEncoder().encode(request) else { return nil }
        payload.append(UInt8(ascii: "\n"))
        let wroteAll = payload.withUnsafeBytes { rawBuf -> Bool in
            guard let base = rawBuf.baseAddress else { return false }
            var sent = 0
            while sent < rawBuf.count {
                let n = write(fd, base.advanced(by: sent), rawBuf.count - sent)
                if n > 0 {
                    sent += n
                } else if n < 0 && errno == EINTR {
                    continue
                } else {
                    return false
                }
            }
            return true
        }
        guard wroteAll else { return nil }

        var responseBuf = Data()
        responseBuf.reserveCapacity(256)
        var chunk = [UInt8](repeating: 0, count: 512)
        while responseBuf.count < SelfGuardProtocol.maxFrameBytes {
            let n = read(fd, &chunk, chunk.count)
            if n > 0 {
                if let nlIdx = chunk[0..<n].firstIndex(of: UInt8(ascii: "\n")) {
                    responseBuf.append(contentsOf: chunk[0..<nlIdx])
                    break
                }
                responseBuf.append(contentsOf: chunk[0..<n])
            } else if n == 0 {
                break
            } else if errno == EINTR {
                continue
            } else {
                return nil
            }
        }
        guard !responseBuf.isEmpty else { return nil }
        return try? JSONDecoder().decode(SelfGuardProtocol.IPCResponse.self, from: responseBuf)
    }

    // MARK: - Native macOS Administrator Elevation (`NSAppleScript` `with administrator privileges`)

    static func shellSingleQuotedCommand(_ argv: [String]) -> String {
        argv.map { arg in
            "'" + arg.replacingOccurrences(of: "'", with: "'\\''") + "'"
        }.joined(separator: " ")
    }

    /// Builds a TOCTOU-proof root shell command (`CWE-367` defense):
    /// Copies `argv[0]` into a `0700` `root:wheel` staging directory in `/var/run`, verifies its pinned `SHA-256` digest
    /// AND (in Release builds) its Apple-anchored Developer ID `codesign` requirement *inside* root-only storage, and executes
    /// only the verified root-owned copy — preventing an unprivileged process from swapping `thieftblock-guardd` while the
    /// macOS Administrator password prompt is displayed.
    static func buildRootStagedExecutionScript(
        argv: [String],
        expectedHelperSHA256: String,
        requireAppleTeamCodesign: Bool
    ) -> String {
        let helperPath = argv[0]
        let quotedHelper = shellSingleQuotedCommand([helperPath])
        let quotedArgs = argv.count > 1 ? (" " + shellSingleQuotedCommand(Array(argv.dropFirst()))) : ""
        let safeHash = expectedHelperSHA256.lowercased().filter { $0.isHexDigit }

        var steps: [String] = [
            "set -eu",
            "umask 077",
            "STAGE=\"/var/run/pro.thieftblock.sgstage.$$\"",
            "/bin/rm -rf \"$STAGE\"",
            "/bin/mkdir -m 0700 \"$STAGE\"",
            "/usr/sbin/chown 0:0 \"$STAGE\"",
            "trap '/bin/rm -rf \"$STAGE\"' EXIT INT TERM HUP",
            "/bin/cp -p -- \(quotedHelper) \"$STAGE/thieftblock-guardd\"",
            "/usr/sbin/chown 0:0 \"$STAGE/thieftblock-guardd\"",
            "/bin/chmod 0700 \"$STAGE/thieftblock-guardd\"",
            "ACTUAL_HASH=\"$(/usr/bin/shasum -a 256 \"$STAGE/thieftblock-guardd\" | /usr/bin/awk '{print $1}')\"",
            "[ \"$ACTUAL_HASH\" = '\(safeHash)' ]"
        ]

        if requireAppleTeamCodesign {
            let req = "anchor apple generic and identifier \"pro.thieftblock.selfguard\" and certificate leaf[subject.OU] = \"\(SelfGuardProtocol.expectedTeamID)\""
            let quotedReq = shellSingleQuotedCommand([req])
            steps.append("/usr/bin/codesign --verify --strict -R=\(quotedReq) \"$STAGE/thieftblock-guardd\"")
        }

        steps.append("\"$STAGE/thieftblock-guardd\"\(quotedArgs)")
        return steps.joined(separator: "; ")
    }

    private static let defaultPrivilegedRunner: PrivilegedCommandRunner = { argv in
        guard let helperPath = argv.first, !helperPath.isEmpty else {
            return .failure(.privilegedOperationFailed("Empty command"))
        }
        guard let expectedSHA256 = CodeSignatureInspector.sha256Hex(forFileAt: helperPath),
              expectedSHA256.count == 64 else {
            return .failure(.helperBinaryMissing(helperPath))
        }

        #if DEBUG
        let requireTeamCodesign = false
        #else
        let requireTeamCodesign = true
        #endif

        let shellCmd = buildRootStagedExecutionScript(
            argv: argv,
            expectedHelperSHA256: expectedSHA256,
            requireAppleTeamCodesign: requireTeamCodesign
        )
        let appleScriptEscaped = shellCmd
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        let scriptSource = "do shell script \"\(appleScriptEscaped)\" with administrator privileges"

        let runBlock = { () -> Result<Void, SelfGuardError> in
            guard let script = NSAppleScript(source: scriptSource) else {
                return .failure(.privilegedOperationFailed("Could not initialize NSAppleScript"))
            }
            var errorDict: NSDictionary?
            _ = script.executeAndReturnError(&errorDict)
            if let err = errorDict {
                if let num = err[NSAppleScript.errorNumber] as? Int, num == -128 {
                    return .failure(.userCancelled)
                }
                let msg = (err[NSAppleScript.errorMessage] as? String) ?? "Administrator execution failed."
                return .failure(.privilegedOperationFailed(msg))
            }
            return .success(())
        }

        if Thread.isMainThread {
            return runBlock()
        }
        return DispatchQueue.main.sync(execute: runBlock)
    }
}
