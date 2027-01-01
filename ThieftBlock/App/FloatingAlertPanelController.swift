import AppKit
import Combine
import SwiftUI

@MainActor
public final class FloatingAlertPresentationState: ObservableObject {
    @Published public private(set) var isActionDwellActive: Bool = false
    private var unlockTask: Task<Void, Never>?

    public init() {}

    func armDwell(duration: TimeInterval) {
        unlockTask?.cancel()
        guard duration > 0 else {
            isActionDwellActive = false
            return
        }
        isActionDwellActive = true
        let nanos = UInt64(max(1, (duration * 1_000_000_000).rounded()))
        unlockTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: nanos)
            guard !Task.isCancelled else { return }
            self?.isActionDwellActive = false
        }
    }

    func clearDwell() {
        unlockTask?.cancel()
        unlockTask = nil
        if isActionDwellActive {
            isActionDwellActive = false
        }
    }
}

@MainActor
public final class FloatingAlertPanelController {
    nonisolated public static let defaultSwapDwellSeconds: TimeInterval = 0.40
    nonisolated public static let defaultSoundCooldownSeconds: TimeInterval = 3.0

    private var panel: NSPanel?
    private(set) var displayedQueueCount = 0
    private weak var coordinator: ProtectionCoordinator?
    private let onOpenDetails: (AccessEvent) -> Void
    private let swapDwellSeconds: TimeInterval
    private let soundCooldownSeconds: TimeInterval
    private let presentationState = FloatingAlertPresentationState()
    private var cancellables: Set<AnyCancellable> = []
    private var lastSoundUptime: TimeInterval = -.greatestFiniteMagnitude
    public private(set) var soundPlayCount: Int = 0
    public private(set) var currentDisplayedEvent: AccessEvent?

    private(set) var approvalNotice: String?

    public var isPanelVisible: Bool {
        panel?.isVisible == true
    }

    public var isActionDwellActive: Bool {
        presentationState.isActionDwellActive
    }

    public init(
        coordinator: ProtectionCoordinator,
        swapDwellSeconds: TimeInterval = FloatingAlertPanelController.defaultSwapDwellSeconds,
        soundCooldownSeconds: TimeInterval = FloatingAlertPanelController.defaultSoundCooldownSeconds,
        onOpenDetails: @escaping (AccessEvent) -> Void
    ) {
        self.coordinator = coordinator
        self.swapDwellSeconds = max(0, swapDwellSeconds)
        self.soundCooldownSeconds = max(0, soundCooldownSeconds)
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
        // @Published delivers in willSet. Derive every control from this same snapshot.
        guard let coordinator else { return }
        if let updated = remainingPending.first(where: { $0.id == displayed.id }) {
            if isPanelVisible {
                display(updated, coordinator: coordinator, notice: approvalNotice, playSound: false,
                        isUserNavigation: true, snapshot: remainingPending)
            }
        } else if let next = remainingPending.first {
            display(next, coordinator: coordinator, notice: nil, playSound: false,
                    isUserNavigation: false, snapshot: remainingPending)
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

    public func showAdjacentPendingHold(offset: Int) {
        guard let coordinator, !coordinator.pendingHeldEvents.isEmpty else { return }
        let pending = coordinator.pendingHeldEvents
        let currentIdx = currentDisplayedEvent.flatMap { cur in
            pending.firstIndex(where: { $0.id == cur.id })
        } ?? 0
        let count = pending.count
        let nextIdx = ((currentIdx + offset) % count + count) % count
        display(pending[nextIdx], coordinator: coordinator, notice: nil, playSound: false, isUserNavigation: true)
    }

    public func presentAlert(for event: AccessEvent, playSound: Bool = true) {
        guard let coordinator else { return }
        // Keep the decision visible when Self-Guard rejects its input. The
        // complete tamper event is still recorded separately in Activity.
        if event.isSelfGuardNotice, event.operation == "synthetic UI (Approve access)",
           let held = currentDisplayedEvent, held.requiresLiveDecision,
           coordinator.pendingHeldEvents.contains(where: { $0.id == held.id }) {
            display(held, coordinator: coordinator, notice: event.selfGuardMessage(L10n.current), playSound: false, isUserNavigation: true)
            return
        }
        // Keep active live holds pinned above passive `.alertOnly` / `.exited` background notices so an incoming
        // non-actionable notice cannot hide or dismiss a frozen process waiting for a user decision.
        if !event.requiresLiveDecision,
           let held = currentDisplayedEvent,
           isPanelVisible,
           held.id != event.id,
           held.requiresLiveDecision,
           coordinator.pendingHeldEvents.contains(where: { $0.id == held.id }) {
            return
        }
        display(event, coordinator: coordinator, notice: nil, playSound: playSound, isUserNavigation: false)
    }

    private func shouldPlayAlertSound(requested: Bool, nowUptime: TimeInterval = ProcessInfo.processInfo.systemUptime) -> Bool {
        guard requested else { return false }
        guard (nowUptime - lastSoundUptime) >= soundCooldownSeconds else { return false }
        lastSoundUptime = nowUptime
        return true
    }

    private func display(
        _ event: AccessEvent,
        coordinator: ProtectionCoordinator,
        notice: String?,
        playSound: Bool,
        isUserNavigation: Bool,
        snapshot: [AccessEvent]? = nil
    ) {
        let wasVisible = isPanelVisible
        let previousID = currentDisplayedEvent?.id
        let isSurpriseDecisionSwap = wasVisible
            && !isUserNavigation
            && previousID != nil
            && previousID != event.id
            && event.requiresLiveDecision

        currentDisplayedEvent = event
        approvalNotice = notice

        if isSurpriseDecisionSwap {
            presentationState.armDwell(duration: swapDwellSeconds)
        } else if previousID != event.id {
            presentationState.clearDwell()
        }

        let pending = snapshot ?? coordinator.pendingHeldEvents
        displayedQueueCount = pending.count
        let queuePos: (index: Int, total: Int)? = {
            guard event.requiresLiveDecision, pending.count > 1,
                  let idx = pending.firstIndex(where: { $0.id == event.id }) else {
                return nil
            }
            return (idx + 1, pending.count)
        }()
        let siblingBatch = coordinator.pendingSiblingBatch(for: event, in: pending)
        let nextLookup = coordinator.nextRelatedLookup(for: event, in: pending)

        let card = CriticalAlertCardView(
            event: event,
            recentLookupCount: coordinator.recentLookupCount(for: event),
            approvalNotice: notice,
            pendingQueuePosition: queuePos,
            siblingBatch: siblingBatch,
            presentationState: presentationState,
            onNavigateQueue: queuePos != nil ? { [weak self] delta in
                self?.showAdjacentPendingHold(offset: delta)
            } : nil,
            onNextLookup: nextLookup.map { id in
                { [weak self, weak coordinator] in
                    guard let self, let coordinator,
                          let next = coordinator.pendingHeldEvents.first(where: { $0.id == id }) else { return }
                    self.display(next, coordinator: coordinator, notice: nil, playSound: false, isUserNavigation: true)
                }
            },
            onKeychainSession: { [weak self, weak coordinator] session in
                guard self?.isActionDwellActive != true,
                      let pending = coordinator?.pendingHeldEvents.first(where: { $0.id == event.id }) else { return }
                coordinator?.allowEvent(pending, duration: .session, triggerEvent: NSApp.currentEvent,
                                        expectedSession: session)
            },
            onAllow: { [weak self, weak coordinator] duration, allVaults in
                guard self?.isActionDwellActive != true,
                      let pending = coordinator?.pendingHeldEvents.first(where: { $0.id == event.id }) else { return }
                coordinator?.allowEvent(pending, duration: duration, applyToAllVaults: allVaults, triggerEvent: NSApp.currentEvent)
                // Pending-hold observation advances the panel only after a successful decision.
            },
            onAllowSiblingBatchOnce: siblingBatch.flatMap { batch in
                batch.allowOnceCount > 1 ? { [weak self, weak coordinator] in
                    guard self?.isActionDwellActive != true,
                          let pending = coordinator?.pendingHeldEvents.first(where: { $0.id == event.id }) else { return }
                    coordinator?.allowSiblingBatchOnce(for: pending, displayed: batch, triggerEvent: NSApp.currentEvent)
                } : nil
            },
            onDenyKill: { [weak self, weak coordinator] in
                guard self?.isActionDwellActive != true,
                      let pending = coordinator?.pendingHeldEvents.first(where: { $0.id == event.id }) else { return }
                coordinator?.denyAndKillEvent(pending)
                self?.closeOrShowNext()
            },
            onDenyBlockPermanently: event.canManageFutureAccess ? { [weak self, weak coordinator] in
                guard self?.isActionDwellActive != true,
                      let pending = coordinator?.pendingHeldEvents.first(where: { $0.id == event.id }) else { return }
                coordinator?.denyAndKillEvent(pending, createPermanentBlockRule: true)
                self?.closeOrShowNext()
            } : nil,
            onDenySiblingBatch: siblingBatch.flatMap { batch in
                batch.denyCount > 1 ? { [weak self, weak coordinator] in
                    guard self?.isActionDwellActive != true,
                          let pending = coordinator?.pendingHeldEvents.first(where: { $0.id == event.id }) else { return }
                    coordinator?.denyAndKillSiblingBatch(for: pending, displayed: batch)
                    self?.closeOrShowNext()
                } : nil
            },
            onMute: { [weak self, weak coordinator] scope in
                guard self?.isActionDwellActive != true else { return }
                coordinator?.muteAlert(for: event, scope: scope, triggerEvent: NSApp.currentEvent)
                self?.closeOrShowNext()
            },
            onViewDetails: { [weak self] in
                self?.onOpenDetails(event)
                self?.dismissPanel()
            },
            onDismiss: { [weak self] in
                self?.deferDecision()
            },
            onDismissReviewNotice: { [weak self] in
                self?.closeOrShowNext()
            }
        )

        // Reset card-local session previews whenever the decision changes.
        let root = AnyView(card.id(event.id))
        let hosting: NSHostingView<AnyView>
        if let existing = panel?.contentView as? NSHostingView<AnyView> {
            hosting = existing
            hosting.rootView = root
        } else {
            hosting = NSHostingView(rootView: root)
            hosting.sizingOptions = [.intrinsicContentSize]
            hosting.frame = NSRect(x: 0, y: 0, width: 440, height: 10)
        }
        hosting.layoutSubtreeIfNeeded()
        let fitting = hosting.fittingSize
        let minHeight: CGFloat = event.requiresLiveDecision ? 240 : 150
        let size = NSSize(width: 440, height: ceil(max(fitting.height, minHeight)))

        let activePanel: NSPanel
        if let existing = panel {
            activePanel = existing
            if activePanel.contentView !== hosting { activePanel.contentView = hosting }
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
        if shouldPlayAlertSound(requested: playSound) {
            soundPlayCount += 1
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
        presentationState.clearDwell()
        approvalNotice = nil
        displayedQueueCount = 0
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
