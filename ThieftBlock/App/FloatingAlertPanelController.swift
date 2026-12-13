import AppKit
import SwiftUI

@MainActor
public final class FloatingAlertPanelController {
    private var panel: NSPanel?
    private weak var coordinator: ProtectionCoordinator?
    private let onOpenDetails: (AccessEvent) -> Void

    public init(coordinator: ProtectionCoordinator, onOpenDetails: @escaping (AccessEvent) -> Void) {
        self.coordinator = coordinator
        self.onOpenDetails = onOpenDetails
    }

    public func presentAlert(for event: AccessEvent) {
        guard let coordinator else { return }

        let card = CriticalAlertCardView(
            event: event,
            onAllow: { [weak self, weak coordinator] duration, allVaults in
                coordinator?.allowEvent(event, duration: duration, applyToAllVaults: allVaults)
                self?.closeOrShowNext()
            },
            onDenyKill: { [weak self, weak coordinator] permanent in
                coordinator?.denyAndKillEvent(event, createPermanentBlockRule: permanent)
                self?.closeOrShowNext()
            },
            onViewDetails: { [weak self] in
                self?.onOpenDetails(event)
                self?.dismissPanel()
            },
            onDismiss: { [weak self] in
                // Hide the floating alert window while keeping the held process visible in the Tray Popover
                // so the user can still Allow (SIGCONT) or Deny (SIGKILL) it without leaving it orphaned.
                self?.dismissPanel()
            }
        )

        let hosting = NSHostingView(rootView: card)
        let fitting = hosting.fittingSize
        let size = NSSize(width: max(fitting.width, 440), height: max(fitting.height, 265))

        let activePanel: NSPanel
        if let existing = panel {
            activePanel = existing
            activePanel.contentView = hosting
            activePanel.setContentSize(size)
        } else {
            let newPanel = NSPanel(
                contentRect: NSRect(origin: .zero, size: size),
                styleMask: [.borderless, .nonactivatingPanel],
                backing: .buffered,
                defer: false
            )
            newPanel.isFloatingPanel = true
            newPanel.level = .statusBar
            newPanel.backgroundColor = .clear
            newPanel.isOpaque = false
            newPanel.hasShadow = true
            newPanel.hidesOnDeactivate = false
            newPanel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .transient]
            newPanel.contentView = hosting
            self.panel = newPanel
            activePanel = newPanel
        }

        positionTopRight(panel: activePanel, size: size)
        activePanel.orderFrontRegardless()
        NSSound.beep()
    }

    private func closeOrShowNext() {
        if let next = coordinator?.pendingHeldEvents.first {
            presentAlert(for: next)
        } else {
            dismissPanel()
        }
    }

    public func dismissPanel() {
        panel?.orderOut(nil)
    }

    private func positionTopRight(panel: NSPanel, size: NSSize) {
        let screen = NSScreen.main ?? NSScreen.screens.first
        let visibleFrame = screen?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1440, height: 900)
        let origin = NSPoint(
            x: visibleFrame.maxX - size.width - 18,
            y: visibleFrame.maxY - size.height - 14
        )
        panel.setFrame(NSRect(origin: origin, size: size), display: true)
    }
}
