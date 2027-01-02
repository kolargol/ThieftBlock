import AppKit
import Combine
import SwiftUI

@MainActor
public final class MenuBarController: NSObject {
    public static let defaultWindowSize = NSSize(width: 1240, height: 740)
    public static let minimumWindowSize = NSSize(width: 1160, height: 640)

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

    private var verifiedContextMenuSession = false

    public func requestQuit(fromVerifiedContextMenu: Bool = false) {
        let triggerEvent = NSApp.currentEvent
        if coordinator.selfGuardEnabled {
            coordinator.beginInteractiveQuitFlow(
                triggerEvent: triggerEvent,
                allowVerifiedMenuSession: fromVerifiedContextMenu,
                closePopover: { [weak self] in self?.closePopover() }
            )
            return
        }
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
        coordinator.onLearningReviewReady = { [weak self] in
            self?.openControlCenter(tab: .learning)
        }
    }

    private var lastStatusState: (mode: VaultProtectionMode, heldCount: Int, updateReady: String?, lang: ResolvedLanguage)?

    private func observeCoordinator() {
        Publishers.CombineLatest4(
            coordinator.$globalMode,
            coordinator.$pendingHeldEvents,
            coordinator.$appLanguage,
            coordinator.$autoUpdateStatus
        )
            .receive(on: RunLoop.main)
            .sink { [weak self] mode, held, _, _ in
                guard let self else { return }
                self.updateStatusIcon(mode: mode, heldCount: held.count)
            }
            .store(in: &cancellables)
    }

    private func updateStatusIcon(mode: VaultProtectionMode, heldCount: Int) {
        let lang = L10n.current
        let readyBadge: String? = {
            switch coordinator.autoUpdateStatus {
            case .readyToInstall(let v, _), .deferredPendingHeldAlerts(let v, _):
                return v
            default:
                return nil
            }
        }()
        if let prev = lastStatusState,
           prev.mode == mode && prev.heldCount == heldCount && prev.updateReady == readyBadge && prev.lang == lang {
            return
        }
        lastStatusState = (mode, heldCount, readyBadge, lang)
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
        if heldCount > 0 {
            button.toolTip = L10n.tr("ThieftBlock — Pending decisions: \(heldCount)",
                                     "ThieftBlock — Oczekujące decyzje: \(heldCount)", lang: lang)
        } else if let ver = readyBadge {
            button.toolTip = L10n.tr(
                "ThieftBlock — \(mode.localizedTitle(lang: lang)) · Update v\(ver) ready to install",
                "ThieftBlock — \(mode.localizedTitle(lang: lang)) · Aktualizacja v\(ver) gotowa do instalacji",
                lang: lang
            )
        } else if coordinator.isLearningModeActive {
            button.toolTip = L10n.tr(
                "ThieftBlock — Learning Mode (Watch Only)",
                "ThieftBlock — Tryb nauki (Tylko nadzór)",
                lang: lang
            )
        } else {
            button.toolTip = "ThieftBlock — \(mode.localizedTitle(lang: lang))"
        }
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
        let lang = L10n.current
        let menu = NSMenu()

        var previousGroup: ControlCenterTab.Group?
        for tab in ControlCenterTab.allCases {
            if let previousGroup, previousGroup != tab.group { menu.addItem(.separator()) }
            previousGroup = tab.group
            let item = NSMenuItem(title: tab.localizedTitle(lang: lang), action: #selector(openSection(_:)),
                                  keyEquivalent: tab == .settings ? "," : "")
            item.target = self
            item.representedObject = tab.rawValue
            menu.addItem(item)
        }

        menu.addItem(.separator())

        let quitItem = NSMenuItem(
            title: L10n.tr("Quit ThieftBlock…", "Zakończ ThieftBlock…", lang: lang),
            action: #selector(quitAction),
            keyEquivalent: coordinator.selfGuardEnabled ? "" : "q"
        )
        quitItem.target = self
        menu.addItem(quitItem)

        statusItem.menu = menu
        verifiedContextMenuSession = SelfGuardManager.beginVerifiedMenuSession(NSApp.currentEvent)
        defer {
            SelfGuardManager.endVerifiedMenuSession()
            verifiedContextMenuSession = false
            statusItem.menu = nil
        }
        button.performClick(nil)
    }

    @objc private func openSection(_ sender: NSMenuItem) {
        guard let raw = sender.representedObject as? String,
              let tab = ControlCenterTab(rawValue: raw) else { return }
        closePopover()
        openControlCenter(tab: tab)
    }

    @objc private func quitAction() {
        requestQuit(fromVerifiedContextMenu: verifiedContextMenuSession)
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

    static func restoreWindowFrame(_ window: NSWindow, in visibleFrame: NSRect, name: NSWindow.FrameAutosaveName) {
        // Restore the size, but keep opening on the user's current display and Space.
        if !window.setFrameAutosaveName(name) {
            NSLog("Could not enable Control Center window frame autosave")
        }
        let size = window.setFrameUsingName(name) ? window.frame.size : defaultWindowSize
        window.setFrame(centeredWindowFrame(size: size, in: visibleFrame), display: false)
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
        // Disable automatic hosting window-sizing constraints so neither tab switches nor long dynamic status/error
        // messages can ever push NSHostingView wider than the user's window frame.
        hosting.sizingOptions = []

        let window = NSWindow(
            contentRect: NSRect(origin: .zero, size: Self.defaultWindowSize),
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        window.title = "ThieftBlock"
        window.toolbarStyle = .unified
        window.isMovableByWindowBackground = false
        window.backgroundColor = .windowBackgroundColor
        window.collectionBehavior = [.moveToActiveSpace, .fullScreenAuxiliary]
        window.minSize = Self.minimumWindowSize
        window.contentMinSize = Self.minimumWindowSize
        window.contentViewController = hosting
        window.isReleasedWhenClosed = false
        Self.restoreWindowFrame(window, in: visibleFrame, name: "ThieftBlock.ControlCenter")

        self.controlCenterWindow = window
        NSApp.activate(ignoringOtherApps: true)
        window.makeKeyAndOrderFront(nil)
    }
}
