import AppKit
import SwiftUI

enum AppRuntime {
    #if DEBUG
    static let isXCTestHost = ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil
    #else
    static let isXCTestHost = false
    #endif
}

public final class AppDelegate: NSObject, NSApplicationDelegate {
    private static let keyErrorNumberCode: AEKeyword = 0x6572_726E // 'errn'
    private var coordinator: ProtectionCoordinator?
    private var menuBarController: MenuBarController?

    public func applicationWillFinishLaunching(_ notification: Notification) {
        if AppRuntime.isXCTestHost {
            return
        }
        NSAppleEventManager.shared().setEventHandler(
            self,
            andSelector: #selector(handleQuitAppleEvent(_:withReplyEvent:)),
            forEventClass: SelfGuardManager.aeCoreEventClass,
            andEventID: SelfGuardManager.aeQuitApplicationID
        )
    }

    public func applicationDidFinishLaunching(_ notification: Notification) {
        // Tray-only enforcement: hide from Dock & Cmd+Tab switcher
        NSApp.setActivationPolicy(.accessory)

        // Skip live background scanners when loaded as XCTest host bundle
        if AppRuntime.isXCTestHost {
            return
        }

        let liveCoordinator = ProtectionCoordinator(
            autoStartMonitoring: true,
            enableInitialLearningOnFreshInstall: true
        )
        self.coordinator = liveCoordinator
        self.menuBarController = MenuBarController(coordinator: liveCoordinator)
    }

    @objc private func handleQuitAppleEvent(_ event: NSAppleEventDescriptor, withReplyEvent replyEvent: NSAppleEventDescriptor) {
        MainActor.assumeIsolated {
            switch SelfGuardManager.evaluateQuitAppleEvent(event) {
            case .allowSystemLogoutOrShutdown:
                coordinator?.approveSystemLogoutOrShutdown()
                NSApplication.shared.terminate(nil)
            case .inProcessQuitRequest:
                NSApplication.shared.terminate(nil)
            case .blockExternalQuit(let senderPID):
                if let coordinator, coordinator.selfGuardEnabled {
                    replyEvent.setParam(
                        NSAppleEventDescriptor(int32: SelfGuardManager.errEventNotPermitted),
                        forKeyword: Self.keyErrorNumberCode
                    )
                    coordinator.recordSelfGuardTamperEvent(.externalAppleEventQuit(senderPID: senderPID))
                    return
                }
                NSApplication.shared.terminate(nil)
            }
        }
    }

    public func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if AppRuntime.isXCTestHost {
            return .terminateNow
        }
        if coordinator?.isRestartingForVerifiedUpdate == true || coordinator?.isSystemLogoutOrShutdownApproved == true {
            coordinator?.stopMonitoring()
            return .terminateNow
        }
        if let coordinator, coordinator.selfGuardEnabled {
            if coordinator.isAuthorizedQuitApproved {
                coordinator.stopMonitoring()
                return .terminateNow
            }
            // Reject any termination path that did not pass through the physical-HID + Touch ID in-app Quit gate
            return .terminateCancel
        }
        guard let coordinator, coordinator.confirmBeforeQuit else {
            coordinator?.stopMonitoring()
            return .terminateNow
        }

        menuBarController?.closePopover()
        NSApp.activate(ignoringOtherApps: true)

        let details = coordinator.quitConfirmationDetails()
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = details.title
        alert.informativeText = details.message
        alert.icon = NSApp.applicationIconImage ?? NSImage(systemSymbolName: "exclamationmark.shield.fill", accessibilityDescription: "Quit ThieftBlock")

        let keepButton = alert.addButton(withTitle: L10n.tr("Keep Protecting", "Kontynuuj ochronę"))
        keepButton.keyEquivalent = "\r"

        let quitButton = alert.addButton(withTitle: L10n.tr("Quit & Stop Protection", "Zakończ i wyłącz ochronę"))
        quitButton.hasDestructiveAction = true

        alert.showsSuppressionButton = true
        alert.suppressionButton?.title = L10n.tr("Don't ask again when quitting", "Nie pytaj ponownie przy zamykaniu")

        let response = alert.runModal()
        if response == .alertSecondButtonReturn {
            if alert.suppressionButton?.state == .on {
                coordinator.confirmBeforeQuit = false
            }
            coordinator.stopMonitoring()
            return .terminateNow
        }
        return .terminateCancel
    }

    public func applicationWillTerminate(_ notification: Notification) {
        coordinator?.stopMonitoring()
        if coordinator?.isRestartingForVerifiedUpdate == false {
            coordinator?.flushActivityHistory()
        }
    }

    public func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        // Tray-only app stays alive in menu bar when Control Center window closes
        false
    }
}

@main
struct ThieftBlockApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate

    var body: some Scene {
        Settings {
            EmptyView()
        }
    }
}
