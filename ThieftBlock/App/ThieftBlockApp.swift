import AppKit
import SwiftUI

public final class AppDelegate: NSObject, NSApplicationDelegate {
    private var coordinator: ProtectionCoordinator?
    private var menuBarController: MenuBarController?

    public func applicationDidFinishLaunching(_ notification: Notification) {
        // Tray-only enforcement: hide from Dock & Cmd+Tab switcher
        NSApp.setActivationPolicy(.accessory)

        // Skip live background scanners when loaded as XCTest host bundle
        if ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil {
            return
        }

        let liveCoordinator = ProtectionCoordinator(autoStartMonitoring: true)
        self.coordinator = liveCoordinator
        self.menuBarController = MenuBarController(coordinator: liveCoordinator)
    }

    public func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil {
            return .terminateNow
        }
        if coordinator?.isRestartingForVerifiedUpdate == true {
            coordinator?.stopMonitoring()
            return .terminateNow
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
