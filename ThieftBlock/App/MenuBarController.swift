import AppKit
import Combine
import SwiftUI

@MainActor
public final class MenuBarController: NSObject {
    public static let defaultWindowSize = NSSize(width: 1160, height: 720)
    public static let minimumWindowSize = NSSize(width: 1080, height: 640)

    private let coordinator: ProtectionCoordinator
    private let statusItem: NSStatusItem
    private let popover: NSPopover
    private var controlCenterWindow: NSWindow?
    private var alertPanelController: FloatingAlertPanelController?
    private var cancellables: Set<AnyCancellable> = []

    public init(coordinator: ProtectionCoordinator) {
        self.coordinator = coordinator
        self.statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        self.popover = NSPopover()
        super.init()

        configurePopover()
        configureStatusButton()
        configureAlertController()
        observeCoordinator()

        // Briefly reveal the tray popover under the menu bar icon on launch so the user immediately spots it
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.35) { [weak self] in
            guard let self, let button = self.statusItem.button, button.window != nil, !self.popover.isShown else {
                return
            }
            self.popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
        }
    }

    private func configurePopover() {
        popover.behavior = .transient
        popover.animates = true
        let rootView = TrayPopoverView(
            coordinator: coordinator,
            onOpenControlCenter: { [weak self] tab in
                self?.popover.performClose(nil)
                self?.openControlCenter(tab: tab)
            },
            onQuit: { [weak self] in
                self?.requestQuit()
            }
        )
        popover.contentViewController = NSHostingController(rootView: rootView)
    }

    public func closePopover() {
        if popover.isShown {
            popover.performClose(nil)
        }
    }

    public func requestQuit() {
        closePopover()
        // Delegates through AppDelegate.applicationShouldTerminate(_:) for confirmation
        NSApplication.shared.terminate(nil)
    }

    private func configureStatusButton() {
        guard let button = statusItem.button else { return }
        button.target = self
        button.action = #selector(handleStatusItemClick(_:))
        button.sendAction(on: [.leftMouseUp, .rightMouseUp])
        updateStatusIcon(mode: coordinator.globalMode, heldCount: coordinator.pendingHeldEvents.count)
    }

    private func configureAlertController() {
        let controller = FloatingAlertPanelController(coordinator: coordinator) { [weak self] triggeredEvent in
            guard let self else { return }
            self.coordinator.focusEventInAccessLog(triggeredEvent.id)
            self.openControlCenter(tab: .accessLog)
        }
        self.alertPanelController = controller
        coordinator.onCriticalAlert = { [weak controller] event in
            controller?.presentAlert(for: event)
        }
    }

    private var lastStatusState: (mode: VaultProtectionMode, heldCount: Int)?

    private func observeCoordinator() {
        Publishers.CombineLatest(coordinator.$globalMode, coordinator.$pendingHeldEvents)
            .receive(on: RunLoop.main)
            .sink { [weak self] mode, held in
                self?.updateStatusIcon(mode: mode, heldCount: held.count)
            }
            .store(in: &cancellables)
    }

    private func updateStatusIcon(mode: VaultProtectionMode, heldCount: Int) {
        if let prev = lastStatusState, prev.mode == mode && prev.heldCount == heldCount {
            return
        }
        lastStatusState = (mode, heldCount)
        guard let button = statusItem.button else { return }
        let symbolName: String
        if heldCount > 0 {
            symbolName = "exclamationmark.shield.fill"
        } else {
            switch mode {
            case .armedHold, .strictStop:
                symbolName = "lock.shield.fill"
            case .watchOnly:
                symbolName = "eye.trianglebadge.exclamationmark.fill"
            case .disabled:
                symbolName = "shield.slash"
            }
        }

        let config = NSImage.SymbolConfiguration(pointSize: 14, weight: .semibold)
        let img = NSImage(systemSymbolName: symbolName, accessibilityDescription: "ThieftBlock")?.withSymbolConfiguration(config)
        img?.isTemplate = (heldCount == 0)
        button.image = img
        button.imagePosition = heldCount > 0 ? .imageLeading : .imageOnly
        button.title = heldCount > 0 ? " \(heldCount)" : ""
        button.toolTip = heldCount > 0
            ? "ThieftBlock — \(heldCount) unauthorized process(es) held"
            : "ThieftBlock — \(mode.rawValue)"
    }

    @objc private func handleStatusItemClick(_ sender: NSStatusBarButton) {
        guard let event = NSApp.currentEvent else {
            togglePopover(sender)
            return
        }
        if event.type == .rightMouseUp || event.modifierFlags.contains(.control) {
            presentContextMenu(on: sender)
        } else {
            togglePopover(sender)
        }
    }

    private func togglePopover(_ sender: NSStatusBarButton) {
        if popover.isShown {
            popover.performClose(sender)
        } else {
            popover.show(relativeTo: sender.bounds, of: sender, preferredEdge: .minY)
            popover.contentViewController?.view.window?.makeKey()
        }
    }

    private func presentContextMenu(on button: NSStatusBarButton) {
        let menu = NSMenu()

        let openLog = NSMenuItem(title: "Open Live Access Log…", action: #selector(openLogAction), keyEquivalent: "l")
        openLog.target = self
        menu.addItem(openLog)

        let openVaults = NSMenuItem(title: "Open Protected Vaults…", action: #selector(openVaultsAction), keyEquivalent: "v")
        openVaults.target = self
        menu.addItem(openVaults)

        menu.addItem(.separator())

        for mode in VaultProtectionMode.allCases {
            let item = NSMenuItem(title: mode.rawValue, action: #selector(selectModeAction(_:)), keyEquivalent: "")
            item.target = self
            item.representedObject = mode.rawValue
            item.state = (coordinator.globalMode == mode) ? .on : .off
            menu.addItem(item)
        }

        menu.addItem(.separator())

        let testItem = NSMenuItem(title: "Run Benign Attack Self-Test", action: #selector(runSelfTestAction), keyEquivalent: "t")
        testItem.target = self
        menu.addItem(testItem)

        let updateTitle = coordinator.autoUpdateStatus.pendingVersionBadge ?? "Check for Updates…"
        let checkUpdatesItem = NSMenuItem(title: updateTitle, action: #selector(checkForUpdatesAction), keyEquivalent: "u")
        checkUpdatesItem.target = self
        menu.addItem(checkUpdatesItem)

        menu.addItem(.separator())

        let autoStartItem = NSMenuItem(title: "Start Automatically When macOS Starts", action: #selector(toggleAutoStartAction), keyEquivalent: "")
        autoStartItem.target = self
        autoStartItem.state = coordinator.launchAtLoginEnabled ? .on : .off
        menu.addItem(autoStartItem)

        let confirmQuitItem = NSMenuItem(title: "Confirm Before Quitting", action: #selector(toggleConfirmQuitAction), keyEquivalent: "")
        confirmQuitItem.target = self
        confirmQuitItem.state = coordinator.confirmBeforeQuit ? .on : .off
        menu.addItem(confirmQuitItem)

        menu.addItem(.separator())

        let quitItem = NSMenuItem(title: "Quit ThieftBlock…", action: #selector(quitAction), keyEquivalent: "q")
        quitItem.target = self
        menu.addItem(quitItem)

        statusItem.menu = menu
        button.performClick(nil)
        statusItem.menu = nil
    }

    @objc private func openLogAction() { openControlCenter(tab: .accessLog) }
    @objc private func openVaultsAction() { openControlCenter(tab: .vaults) }

    @objc private func selectModeAction(_ sender: NSMenuItem) {
        guard let raw = sender.representedObject as? String,
              let mode = VaultProtectionMode(rawValue: raw) else { return }
        coordinator.setGlobalProtectionMode(mode)
    }

    @objc private func runSelfTestAction() {
        coordinator.runLiveProtectionSelfTest()
    }

    @objc private func checkForUpdatesAction() {
        switch coordinator.autoUpdateStatus {
        case .deferredPendingHeldAlerts, .readyToInstall:
            openControlCenter(tab: .settings)
            coordinator.installStagedUpdateNow()
        default:
            openControlCenter(tab: .settings)
            coordinator.checkForUpdates(userInitiated: true)
        }
    }

    @objc private func toggleAutoStartAction() {
        coordinator.setLaunchAtLoginEnabled(!coordinator.launchAtLoginEnabled)
    }

    @objc private func toggleConfirmQuitAction() {
        coordinator.confirmBeforeQuit.toggle()
    }

    @objc private func quitAction() {
        requestQuit()
    }

    public static func centeredWindowFrame(size: NSSize, in visibleFrame: NSRect) -> NSRect {
        let maxW = max(minimumWindowSize.width, visibleFrame.width - 32)
        let maxH = max(minimumWindowSize.height, visibleFrame.height - 32)
        let clampedW = min(max(size.width, minimumWindowSize.width), maxW)
        let clampedH = min(max(size.height, minimumWindowSize.height), maxH)
        let originX = round(visibleFrame.midX - clampedW / 2.0)
        let originY = round(visibleFrame.midY - clampedH / 2.0)
        return NSRect(x: originX, y: originY, width: clampedW, height: clampedH)
    }

    private static func currentActiveVisibleFrame() -> NSRect {
        let mouseLocation = NSEvent.mouseLocation
        if let mouseScreen = NSScreen.screens.first(where: { NSMouseInRect(mouseLocation, $0.frame, false) }) {
            return mouseScreen.visibleFrame
        }
        return (NSScreen.main ?? NSScreen.screens.first)?.visibleFrame
            ?? NSRect(x: 0, y: 0, width: 1440, height: 900)
    }

    public func openControlCenter(tab: ControlCenterTab = .accessLog) {
        coordinator.selectedTab = tab
        // Strictly maintain tray-only (.accessory) activation policy — never add a Dock icon!
        NSApp.setActivationPolicy(.accessory)

        let visibleFrame = Self.currentActiveVisibleFrame()

        if let window = controlCenterWindow {
            // Ensure the window always materializes in the user's CURRENT active macOS Space
            // instead of pulling the user back to a previous Virtual Desktop / Space.
            window.collectionBehavior = [.moveToActiveSpace, .fullScreenAuxiliary]

            let alreadyVisibleHere = window.isVisible && window.isOnActiveSpace
            if !alreadyVisibleHere {
                if window.isVisible && !window.isOnActiveSpace {
                    window.orderOut(nil)
                }
                // Preserve whatever custom size the user resized the window to, centered on the current screen
                let preservedUserSize = window.frame.size
                let centered = Self.centeredWindowFrame(size: preservedUserSize, in: visibleFrame)
                window.setFrame(centered, display: true)
            }

            NSApp.activate(ignoringOtherApps: true)
            window.makeKeyAndOrderFront(nil)
            return
        }

        let contentView = ControlCenterView(coordinator: coordinator)
        let hosting = NSHostingController(rootView: contentView)
        // Lock hosting sizingOptions to .minSize so switching SwiftUI tabs NEVER alters the user's chosen window size
        hosting.sizingOptions = [.minSize]

        let initialFrame = Self.centeredWindowFrame(size: Self.defaultWindowSize, in: visibleFrame)

        let window = NSWindow(
            contentRect: initialFrame,
            styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
            backing: .buffered,
            defer: false
        )
        window.title = "ThieftBlock — macOS Secrets & Vault Guard"
        window.titlebarAppearsTransparent = true
        window.titleVisibility = .hidden
        window.isMovableByWindowBackground = false
        window.backgroundColor = NSColor(calibratedRed: 0.06, green: 0.07, blue: 0.10, alpha: 1.0)
        window.collectionBehavior = [.moveToActiveSpace, .fullScreenAuxiliary]
        window.minSize = Self.minimumWindowSize
        window.contentMinSize = Self.minimumWindowSize
        window.contentViewController = hosting
        window.isReleasedWhenClosed = false
        // Apply centered frame AFTER setting contentViewController (which otherwise resets frame origin to 0,0)
        window.setFrame(initialFrame, display: true)

        self.controlCenterWindow = window
        NSApp.activate(ignoringOtherApps: true)
        window.makeKeyAndOrderFront(nil)
    }
}
