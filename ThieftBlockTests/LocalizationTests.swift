import AppKit
import Foundation
import SwiftUI
import XCTest
@testable import ThieftBlock

@MainActor
final class LocalizationTests: XCTestCase {
    private var tempRoot: URL!

    func testLegacyReviewAndSettingsStayInsideControlCenterWindow() async throws {
        let storage = tempRoot.appendingPathComponent("config")
        try FileManager.default.createDirectory(at: storage, withIntermediateDirectories: true)
        try Data("{}".utf8).write(to: storage.appendingPathComponent("config.json"))
        let coordinator = ProtectionCoordinator(homeDirectory: tempRoot.path, storageDirectory: storage, autoStartMonitoring: false)
        XCTAssertTrue(coordinator.hasUnsignedLegacySettings)
        let previousLanguage = coordinator.appLanguage
        defer { coordinator.appLanguage = previousLanguage }

        func splitView(in view: NSView) -> NSSplitView? {
            if let split = view as? NSSplitView { return split }
            for child in view.subviews {
                if let split = splitView(in: child) { return split }
            }
            return nil
        }

        for language in [AppLanguage.english, .polish] {
            coordinator.appLanguage = language
            // Review opens directly on Settings. Reuse the same window for sidebar navigation.
            coordinator.selectedTab = .settings
            let host = NSHostingController(rootView: ControlCenterView(coordinator: coordinator))
            host.sizingOptions = []
            let window = NSWindow(contentRect: NSRect(origin: .zero, size: MenuBarController.minimumWindowSize),
                                  styleMask: [.titled, .closable, .resizable], backing: .buffered, defer: false)
            window.isReleasedWhenClosed = false
            window.contentViewController = host
            defer { window.close() }

            for (tab, size) in [(ControlCenterTab.settings, MenuBarController.minimumWindowSize),
                                (.rules, MenuBarController.defaultWindowSize),
                                (.settings, NSSize(width: 1460, height: 800))] {
                window.setContentSize(size)
                coordinator.selectedTab = tab
                await Task.yield()
                host.view.layoutSubtreeIfNeeded()
                let split = try XCTUnwrap(splitView(in: host.view))
                let frame = split.convert(split.bounds, to: host.view)
                XCTAssertGreaterThanOrEqual(frame.minY, -1, "\(language) \(tab)")
                XCTAssertLessThanOrEqual(frame.maxY, host.view.bounds.maxY + 1, "\(language) \(tab)")
            }
        }
    }

    override func setUpWithError() throws {
        try super.setUpWithError()
        tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("LocalizationTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        LocalizationManager.shared.setPreference(.system)
        try? FileManager.default.removeItem(at: tempRoot)
        try super.tearDownWithError()
    }

    func testAutomaticMacOSSystemLanguageDetectionRespectsPreferredLanguagesPriority() {
        // Polish primary macOS system language
        XCTAssertEqual(
            LocalizationManager.detectSystemLanguage(preferredLanguages: ["pl-PL", "en-US"]),
            .polish
        )
        XCTAssertEqual(
            LocalizationManager.detectSystemLanguage(preferredLanguages: ["pl", "en"]),
            .polish
        )
        XCTAssertEqual(
            LocalizationManager.detectSystemLanguage(preferredLanguages: ["pl_PL"]),
            .polish
        )

        // English primary with Polish secondary -> respects priority order -> English
        XCTAssertEqual(
            LocalizationManager.detectSystemLanguage(preferredLanguages: ["en-PL", "pl-PL"]),
            .english
        )
        XCTAssertEqual(
            LocalizationManager.detectSystemLanguage(preferredLanguages: ["en-US", "pl-PL"]),
            .english
        )

        // Unsupported primary with Polish secondary -> falls back to Polish before English
        XCTAssertEqual(
            LocalizationManager.detectSystemLanguage(preferredLanguages: ["de-DE", "pl-PL", "en-US"]),
            .polish
        )

        // Unsupported languages only -> safe fallback to English
        XCTAssertEqual(
            LocalizationManager.detectSystemLanguage(preferredLanguages: ["fr-FR", "es-ES"]),
            .english
        )
        XCTAssertEqual(
            LocalizationManager.detectSystemLanguage(preferredLanguages: []),
            .english
        )
    }

    func testPolishThreeFormGrammaticalPluralization() {
        XCTAssertEqual(L10n.polishPlural(1, one: "proces", few: "procesy", many: "procesów"), "proces")
        XCTAssertEqual(L10n.polishPlural(2, one: "proces", few: "procesy", many: "procesów"), "procesy")
        XCTAssertEqual(L10n.polishPlural(4, one: "proces", few: "procesy", many: "procesów"), "procesy")
        XCTAssertEqual(L10n.polishPlural(5, one: "proces", few: "procesy", many: "procesów"), "procesów")
        XCTAssertEqual(L10n.polishPlural(12, one: "proces", few: "procesy", many: "procesów"), "procesów")
        XCTAssertEqual(L10n.polishPlural(14, one: "proces", few: "procesy", many: "procesów"), "procesów")
        XCTAssertEqual(L10n.polishPlural(21, one: "proces", few: "procesy", many: "procesów"), "procesów")
        XCTAssertEqual(L10n.polishPlural(22, one: "proces", few: "procesy", many: "procesów"), "procesy")
        XCTAssertEqual(L10n.polishPlural(25, one: "proces", few: "procesy", many: "procesów"), "procesów")
        XCTAssertEqual(L10n.polishPlural(0, one: "proces", few: "procesy", many: "procesów"), "procesów")
    }

    func testCoordinatorLanguageSelectionDefaultsToSystemSwitchesLiveAndPersists() {
        let storageDir = tempRoot.appendingPathComponent("lang-storage", isDirectory: true)
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false
        )

        // Defaults to automatic macOS system language
        XCTAssertEqual(coordinator.appLanguage, .system)

        // Pin explicitly to Polish
        coordinator.appLanguage = .polish
        XCTAssertEqual(LocalizationManager.shared.activeLanguage, .polish)
        XCTAssertEqual(coordinator.quitConfirmationDetails().title, "Zakończyć ThieftBlock i wyłączyć ochronę?")
        XCTAssertTrue(coordinator.launchAtLoginStatusNote.contains("pasku menu macOS"))

        // Pin explicitly to English
        coordinator.appLanguage = .english
        XCTAssertEqual(LocalizationManager.shared.activeLanguage, .english)
        XCTAssertEqual(coordinator.quitConfirmationDetails().title, "Quit ThieftBlock and Stop Protection?")
        XCTAssertTrue(coordinator.launchAtLoginStatusNote.contains("macOS menu bar tray"))

        // Switch back to Polish and verify persistence across reload
        coordinator.appLanguage = .polish
        let reloaded = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false
        )
        XCTAssertEqual(reloaded.appLanguage, .polish)
        XCTAssertEqual(LocalizationManager.shared.activeLanguage, .polish)
    }

    func testActivityColumnsFitNarrowWindowsWithoutLosingPreferredWidths() {
        let preferences = ActivityWidths(timestamp: 110, process: 350, status: 190, inspector: 490)
        let narrowWidth = MenuBarController.minimumWindowSize.width - 240 - 48
        let fitted = preferences.fitted(to: narrowWidth)
        let remaining = narrowWidth - fitted.timestamp - fitted.process - fitted.status - fitted.inspector
        XCTAssertGreaterThanOrEqual(remaining - 32 - 36 - 14, 110)
        XCTAssertGreaterThanOrEqual(fitted.inspector, 300)
        XCTAssertGreaterThanOrEqual(fitted.process, 112)
        let restored = preferences.fitted(to: 1500)
        XCTAssertEqual(restored.process, preferences.process)
        XCTAssertEqual(restored.inspector, preferences.inspector)
    }

    func testPolishCatalogCompletenessAndZeroWrappingLayoutWidths() {
        // Verify all UI enums provide non-empty, single-line Polish labels distinct from English
        for tab in ControlCenterTab.allCases {
            let pl = tab.localizedTitle(lang: .polish)
            XCTAssertFalse(pl.isEmpty || pl.contains("\n"))
            XCTAssertNotEqual(pl, tab.localizedTitle(lang: .english))
        }
        for mode in VaultProtectionMode.allCases {
            let pl = mode.localizedTitle(lang: .polish)
            let plShort = mode.localizedShortLabel(lang: .polish)
            XCTAssertFalse(pl.isEmpty || pl.contains("\n"))
            XCTAssertFalse(plShort.isEmpty || plShort.contains("\n"))
            XCTAssertNotEqual(pl, mode.localizedTitle(lang: .english))
        }
        for cat in VaultCategory.allCases {
            let pl = cat.localizedTitle(lang: .polish)
            XCTAssertFalse(pl.isEmpty || pl.contains("\n"))
            XCTAssertNotEqual(pl, cat.localizedTitle(lang: .english))
        }
        for verdict in AccessVerdict.allCases {
            let pl = verdict.localizedBadgeText(lang: .polish)
            XCTAssertFalse(pl.isEmpty || pl.contains("\n"))
            XCTAssertNotEqual(pl, verdict.localizedBadgeText(lang: .english))
        }
        for kind in LogFilterKind.allCases {
            let pl = kind.localizedTitle(lang: .polish)
            XCTAssertFalse(pl.isEmpty || pl.contains("\n"))
            XCTAssertNotEqual(pl, kind.localizedTitle(lang: .english))
        }

        // Render main SwiftUI surfaces in Polish and verify intrinsic widths fit comfortably without horizontal overflow
        let storageDir = tempRoot.appendingPathComponent("ui-fit-storage", isDirectory: true)
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false
        )
        coordinator.appLanguage = .polish

        let sampleHeldEvent = AccessEvent(
            actor: ProcessInfoRecord(
                pid: 4821,
                executablePath: "/usr/bin/python3",
                processName: "python3",
                arguments: ["python3", "dump_secrets.py"],
                ancestry: [
                    AncestorProcess(pid: 901, name: "Terminal", executablePath: "/System/Applications/Utilities/Terminal.app"),
                    AncestorProcess(pid: 944, name: "zsh", executablePath: "/bin/zsh")
                ]
            ),
            vaultID: "pm.keychain",
            vaultName: "macOS Keychain",
            vaultCategory: .passwordManager,
            touchedPath: "/Users/test/Library/Keychains/login.keychain-db",
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "Nieautoryzowany odczyt.",
            isProcessCurrentlyHeld: true
        )
        coordinator.ingestDetectedEvent(sampleHeldEvent)

        // Exercise each sidebar destination with a pending decision.
        for tab in ControlCenterTab.allCases {
            coordinator.selectedTab = tab
            for scheme in [ColorScheme.light, .dark] {
                let ccController = NSHostingController(rootView: ControlCenterView(coordinator: coordinator).environment(\.colorScheme, scheme))
                let minimum = ccController.sizeThatFits(in: .zero)
                XCTAssertLessThanOrEqual(minimum.width, MenuBarController.minimumWindowSize.width, "\(tab.rawValue) in \(scheme)")
                XCTAssertLessThanOrEqual(minimum.height, MenuBarController.minimumWindowSize.height, "\(tab.rawValue) in \(scheme)")
            }
        }

        // Compact popover with a pending decision and all five recent rows.
        for index in 0..<5 {
            let event = AccessEvent(
                timestamp: Date().addingTimeInterval(-Double(index) * 24 * 3600 / 2),
                actor: sampleHeldEvent.actor, vaultID: "fixture.\(index)", vaultName: "Keychain",
                vaultCategory: .passwordManager, touchedPath: sampleHeldEvent.touchedPath,
                verdict: .allowed, threatKind: .ownerAccess, reason: "Test"
            )
            coordinator.ingestDetectedEvent(event)
        }
        XCTAssertEqual(AccessLogGrouping.recentActivity(events: coordinator.accessLog).count, 5)
        let popoverHosting = NSHostingView(
            rootView: TrayPopoverView(
                coordinator: coordinator,
                onOpenControlCenter: { _ in },
                onQuit: {}
            )
        )
        XCTAssertEqual(popoverHosting.fittingSize.width, 380)
        XCTAssertLessThan(popoverHosting.fittingSize.height, 500)

        // 3. Floating Critical Alert Card in Polish fits cleanly at 440pt and formats Polish forensic summary
        let alertHosting = NSHostingView(
            rootView: CriticalAlertCardView(
                event: sampleHeldEvent,
                onAllow: { _, _ in },
                onDenyKill: {},
                onViewDetails: {},
                onDismiss: {}
            )
        )
        XCTAssertEqual(alertHosting.fittingSize.width, 440)

        for outcome in [InterventionOutcome.exited, .alertOnly, .protectedSystemProcess, .failed] {
            var historical = sampleHeldEvent
            historical.isProcessCurrentlyHeld = false
            historical.intervention = outcome
            let notice = NSHostingView(rootView: CriticalAlertCardView(
                event: historical, onAllow: { _, _ in XCTFail() }, onDenyKill: { XCTFail() },
                onViewDetails: {}, onDismiss: {}
            ))
            XCTAssertEqual(notice.fittingSize.width, 440)
            XCTAssertFalse(historical.localizedAlertHeadline(lang: .polish, includeStatus: false)
                .contains(historical.statusLabel(.polish)))
        }

        let polishReport = sampleHeldEvent.formattedForensicReport(lang: .polish)
        XCTAssertTrue(polishReport.contains("ThieftBlock — Analiza zdarzenia"))
        XCTAssertTrue(polishReport.contains("Pęk kluczy macOS"))
        XCTAssertTrue(polishReport.contains("WSTRZYMANO"))

        // 4. Unsigned held alert ("Code identity unavailable" -> single `Allow Once` button) keeps compact button sizing
        //    matching `Allow` menu alerts, and `TrayPopoverView` bordered mode menu fits across all global modes in EN & PL.
        func findSegmentedControlX(in view: NSView, relativeTo root: NSView) -> CGFloat? {
            if view is NSSegmentedControl {
                return view.convert(view.bounds, to: root).minX
            }
            for child in view.subviews {
                if let found = findSegmentedControlX(in: child, relativeTo: root) {
                    return found
                }
            }
            return nil
        }

        for langPref in [AppLanguage.english, .polish] {
            coordinator.appLanguage = langPref
            let alertWindow = NSWindow(
                contentRect: NSRect(x: 0, y: 0, width: 440, height: 360),
                styleMask: [.borderless],
                backing: .buffered,
                defer: false
            )
            let unsignedCard = NSHostingView(
                rootView: CriticalAlertCardView(
                    event: sampleHeldEvent,
                    onAllow: { _, _ in },
                    onDenyKill: {},
                    onDenyBlockPermanently: {},
                    onViewDetails: {},
                    onDismiss: {}
                )
            )
            alertWindow.contentView = unsignedCard
            unsignedCard.layoutSubtreeIfNeeded()
            if let denyOriginX = findSegmentedControlX(in: unsignedCard, relativeTo: unsignedCard) {
                // With 20pt leading padding + 8pt spacing, a compact `Allow Once` button places `Deny & Kill` well under 165pt
                // (previously `.frame(maxWidth: .infinity)` stretched `Allow Once` to >200pt, pushing `Deny & Kill` past 230pt).
                XCTAssertLessThan(denyOriginX, 165, "Allow Once button stretched excessively in \(langPref): denyOriginX=\(denyOriginX)")
            } else {
                XCTFail("Expected Deny & Kill split menu control in CriticalAlertCardView for \(langPref)")
            }

            for mode in VaultProtectionMode.allCases {
                coordinator.requestGlobalProtectionModeChange(mode)
                let pop = NSHostingView(
                    rootView: TrayPopoverView(
                        coordinator: coordinator,
                        onOpenControlCenter: { _ in },
                        onQuit: {}
                    )
                )
                XCTAssertEqual(pop.fittingSize.width, 380)
                XCTAssertLessThan(pop.fittingSize.height, 500)
            }
        }
    }

    func testDynamicBilingualEventReasonsSelfGuardNoticesCredentialLabelsAndDescriptorBudget() {
        let storageDir = tempRoot.appendingPathComponent("bilingual-dynamic", isDirectory: true)
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempRoot.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false
        )

        // 1. Record a Self-Guard tamper notice while English is active, then switch to Polish and verify dynamic re-rendering
        coordinator.appLanguage = .english
        coordinator.recordSelfGuardTamperEvent(.posixSignal("SIGTERM"))
        let sgEvent = coordinator.accessLog[0]
        XCTAssertEqual(sgEvent.localizedVaultDisplayName(lang: .english), "ThieftBlock Self-Guard")
        XCTAssertEqual(sgEvent.localizedVaultDisplayName(lang: .polish), "Ochrona własna ThieftBlock (Self-Guard)")
        XCTAssertTrue(sgEvent.localizedReason(lang: .english).contains("Self-Guard intercepted and ignored"))
        XCTAssertTrue(sgEvent.localizedReason(lang: .polish).contains("Self-Guard przechwycił i zignorował"))
        XCTAssertTrue(sgEvent.localizedAlertHeadline(lang: .polish).contains("Zewnętrzny nadawca sygnału"))

        // 2. PolicyEngine stored English reasons re-render dynamically in Polish (including localized vault names)
        let policyEvent = AccessEvent(
            actor: ProcessInfoRecord(pid: 9123, executablePath: "/usr/bin/curl", processName: "curl"),
            vaultID: "shell.ssh",
            vaultName: "SSH Keys (.ssh)",
            vaultCategory: .shellCredential,
            touchedPath: "/Users/test/.ssh/id_ed25519",
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "zsh › curl is not an authorized owner of SSH Keys (.ssh)."
        )
        XCTAssertEqual(
            policyEvent.localizedReason(lang: .polish),
            "zsh › curl nie jest autoryzowanym właścicielem sejfu Klucze SSH (.ssh)."
        )
        XCTAssertTrue(policyEvent.formattedForensicReport(lang: .polish).contains("nie jest autoryzowanym właścicielem sejfu Klucze SSH (.ssh)."))

        // 3. Every built-in CredentialHardener audit item has a localized Polish label and recommendation
        let auditItems = CredentialHardener().auditShellCredentials(homeDirectory: tempRoot.path)
        XCTAssertFalse(auditItems.isEmpty)
        for item in auditItems {
            let plLabel = L10n.localizedCredentialAuditLabel(id: item.id, fallback: item.label, lang: .polish)
            let plRec = L10n.localizedCredentialRecommendation(item.recommendation, lang: .polish)
            XCTAssertFalse(plLabel.isEmpty)
            XCTAssertEqual(plRec, "Brak pliku na dysku")
        }
        XCTAssertEqual(
            L10n.localizedIdentityIssue("Pinned custom owner binary hash changed on disk.", lang: .polish),
            "Skrót przypiętego pliku binarnego właściciela uległ zmianie na dysku."
        )

        // 4. RLIMIT_NOFILE raises dynamic EVFILT_VNODE watcher budget above the legacy 96 cap
        XCTAssertGreaterThanOrEqual(FileAccessMonitor.maxVNodeWatchers, 256)

        // 5. Bidirectional EN <-> PL resolution notes & atime reasons switch cleanly without sticky strings
        let resolutionPairs: [(en: String, pl: String)] = [
            ("SIGKILL sent", "Wysłano SIGKILL"),
            ("Watchdog sent SIGKILL.", "Strażnik wysłał SIGKILL."),
            ("Original process no longer held.", "Pierwotny proces nie jest już wstrzymany."),
            (
                "Suspension could not be confirmed; watchdog sent SIGKILL.",
                "Nie potwierdzono wstrzymania procesu; strażnik wysłał SIGKILL."
            ),
            (
                "Process resumed without approval after confirmed suspension; watchdog sent SIGKILL.",
                "Proces wznowiono bez zgody po potwierdzonym wstrzymaniu; strażnik wysłał SIGKILL."
            )
        ]
        for pair in resolutionPairs {
            XCTAssertEqual(L10n.localizedResolutionNote(pair.en, lang: .polish), pair.pl)
            XCTAssertEqual(L10n.localizedResolutionNote(pair.pl, lang: .english), pair.en)
        }
        XCTAssertEqual(
            L10n.localizedEventReason(
                "Access time changed. The displayed process is only a possible reader.",
                vaultName: "Custom",
                localizedVault: "Custom",
                lang: .polish
            ),
            "Zmienił się czas dostępu. Nie potwierdzono odczytu przez wskazany proces."
        )
        XCTAssertEqual(
            L10n.localizedEventReason(
                "Zmienił się czas dostępu. Nie potwierdzono odczytu przez wskazany proces.",
                vaultName: "Custom",
                localizedVault: "Custom",
                lang: .english
            ),
            "Access time changed. The displayed process is only a possible reader."
        )
    }
}
