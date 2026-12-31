import AppKit
import Combine
import SwiftUI

@MainActor
public final class FloatingAlertPanelController {
    private var panel: NSPanel?
    private weak var coordinator: ProtectionCoordinator?
    private let onOpenDetails: (AccessEvent) -> Void
    private var cancellables: Set<AnyCancellable> = []
    public private(set) var currentDisplayedEvent: AccessEvent?

    private(set) var approvalNotice: String?

    public var isPanelVisible: Bool {
        panel?.isVisible == true
    }

    public init(coordinator: ProtectionCoordinator, onOpenDetails: @escaping (AccessEvent) -> Void) {
        self.coordinator = coordinator
        self.onOpenDetails = onOpenDetails
        observeCoordinator(coordinator)
    }

    private func observeCoordinator(_ coordinator: ProtectionCoordinator) {
        coordinator.$pendingHeldEvents
            .dropFirst()
            .sink { [weak self] remainingPending in
                self?.handlePendingHeldEventsChanged(remainingPending)
            }
            .store(in: &cancellables)

        coordinator.$accessLog
            .dropFirst()
            .sink { [weak self] updatedLog in
                self?.handleAccessLogChanged(updatedLog)
            }
            .store(in: &cancellables)

        coordinator.$globalMode
            .dropFirst()
            .sink { [weak self] newMode in
                if newMode == .disabled {
                    self?.dismissPanel()
                }
            }
            .store(in: &cancellables)
    }

    private func handlePendingHeldEventsChanged(_ remainingPending: [AccessEvent]) {
        guard let displayed = currentDisplayedEvent, displayed.isProcessCurrentlyHeld else {
            return
        }
        let stillPending = remainingPending.contains { pending in
            pending.id == displayed.id
        }
        guard !stillPending else { return }

        if let next = remainingPending.first {
            presentAlert(for: next, playSound: false)
        } else {
            dismissPanel()
        }
    }

    private func handleAccessLogChanged(_ updatedLog: [AccessEvent]) {
        guard let displayed = currentDisplayedEvent, !displayed.isProcessCurrentlyHeld else {
            return
        }
        guard let matching = updatedLog.first(where: { $0.id == displayed.id }) else {
            // Log was cleared while a non-held alert card was visible
            closeOrShowNext()
            return
        }
        if matching.verdict == .allowed || matching.resolutionNote != displayed.resolutionNote {
            closeOrShowNext()
        }
    }

    public func presentAlert(for event: AccessEvent, playSound: Bool = true) {
        guard let coordinator else { return }
        // Keep the decision visible when Self-Guard rejects its input. The
        // complete tamper event is still recorded separately in Activity.
        if event.isSelfGuardNotice, event.operation == "synthetic UI (Approve access)",
           let held = currentDisplayedEvent, held.requiresLiveDecision,
           coordinator.pendingHeldEvents.contains(where: { $0.id == held.id }) {
            display(held, coordinator: coordinator, notice: event.selfGuardMessage(L10n.current), playSound: false)
            return
        }
        display(event, coordinator: coordinator, notice: nil, playSound: playSound)
    }

    private func display(_ event: AccessEvent, coordinator: ProtectionCoordinator, notice: String?, playSound: Bool) {
        currentDisplayedEvent = event
        approvalNotice = notice
        let nextLookup = coordinator.nextRelatedLookup(for: event)
        let card = CriticalAlertCardView(
            event: event,
            recentLookupCount: coordinator.recentLookupCount(for: event),
            approvalNotice: notice,
            onNextLookup: nextLookup.map { id in
                { [weak self, weak coordinator] in
                    guard let next = coordinator?.pendingHeldEvents.first(where: { $0.id == id }) else { return }
                    self?.presentAlert(for: next, playSound: false)
                }
            },
            onKeychainSession: { [weak coordinator] session in
                guard let pending = coordinator?.pendingHeldEvents.first(where: { $0.id == event.id }) else { return }
                coordinator?.allowEvent(pending, duration: .session, triggerEvent: NSApp.currentEvent,
                                        expectedSession: session)
            },
            onAllow: { [weak coordinator] duration, allVaults in
                guard let pending = coordinator?.pendingHeldEvents.first(where: { $0.id == event.id }) else { return }
                coordinator?.allowEvent(pending, duration: duration, applyToAllVaults: allVaults, triggerEvent: NSApp.currentEvent)
                // Pending-hold observation advances the panel only after a successful decision.
            },
            onDenyKill: { [weak self, weak coordinator] in
                guard let pending = coordinator?.pendingHeldEvents.first(where: { $0.id == event.id }) else { return }
                coordinator?.denyAndKillEvent(pending)
                self?.closeOrShowNext()
            },
            onMute: { [weak self, weak coordinator] scope in
                coordinator?.muteAlert(for: event, scope: scope)
                self?.closeOrShowNext()
            },
            onViewDetails: { [weak self] in
                self?.onOpenDetails(event)
                self?.dismissPanel()
            },
            onDismiss: { [weak self] in
                self?.deferDecision()
            }
        )

        let hosting = NSHostingView(rootView: card)
        let fitting = hosting.fittingSize
        let size = NSSize(width: 440, height: max(fitting.height, 265))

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
        if playSound {
            NSSound.beep()
        }
    }

    private func closeOrShowNext() {
        if let next = coordinator?.pendingHeldEvents.first {
            if currentDisplayedEvent?.id != next.id {
                presentAlert(for: next, playSound: false)
            }
        } else {
            dismissPanel()
        }
    }

    func deferDecision() {
        if let event = currentDisplayedEvent, event.isProcessCurrentlyHeld {
            // Select the pending decision without opening the window or changing the current tab.
            coordinator?.focusedEventID = event.id
        }
        dismissPanel()
    }

    public func dismissPanel() {
        approvalNotice = nil
        currentDisplayedEvent = nil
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
