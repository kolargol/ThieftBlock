import Foundation

enum IncidentRecoveryAdvisor {

    static func steps(
        incident: BehavioralIncident,
        exposedVaults: [IncidentInvestigation.AffectedVaultRecord],
        signatures: [IncidentInvestigation.SignatureSummaryRecord],
        exposure: IncidentInvestigation.UnresolvedExposure
    ) -> [IncidentInvestigation.RecoveryStep] {
        var steps: [IncidentInvestigation.RecoveryStep] = []
        let exposedIDs = Set(exposedVaults.map(\.vaultID))
        let hasSSHAgentTouch = incident.events.contains { $0.threatKind == .sshAgentAbuse && $0.hasUnresolvedReadExposure }

        if exposure.activePendingHoldCount > 0 {
            let count = exposure.activePendingHoldCount
            steps.append(
                IncidentInvestigation.RecoveryStep(
                    kind: .decidePendingHolds,
                    symbolName: "pause.circle.fill",
                    englishTitle: "Review pending decisions (\(count))",
                    polishTitle: "Sprawdź oczekujące decyzje (\(count))",
                    englishDetail: "Marking an investigation resolved does not resume or terminate paused processes. Select each held event in Activity to Allow or Deny.",
                    polishDetail: "Oznaczenie incydentu jako rozwiązanego nie wznawia ani nie kończy wstrzymanych procesów. Wybierz wstrzymane zdarzenie w Aktywności, aby Zezwolić lub Odrzucić.",
                    destinationTab: nil
                )
            )
        }

        let observedVaults = Set(exposedVaults.lazy.filter { $0.pathAssessments.values.contains(.open) }.map(\.vaultID))
        if incident.isVerifiedSystemService || incident.severity != .high || !exposedIDs.isSubset(of: observedVaults) {
            steps.append(.init(
                kind: .verifyActivity, symbolName: "magnifyingglass",
                englishTitle: "Verify the activity before taking action",
                polishTitle: "Sprawdź aktywność przed podjęciem działań",
                englishDetail: incident.isVerifiedSystemService
                    ? "Check whether a scheduled backup or indexing task explains this activity."
                    : "Compare the app, timing and targets with your actions. If unexpected, review account activity. Command intent alone does not establish a read.",
                polishDetail: incident.isVerifiedSystemService
                    ? "Sprawdź, czy trwało zaplanowane tworzenie kopii zapasowej lub indeksowanie."
                    : "Porównaj aplikację, czas i cele z własnymi działaniami. Jeśli są nietypowe, sprawdź aktywność kont. Sam zamiar nie dowodzi odczytu.",
                destinationTab: nil
            ))
            if incident.isVerifiedSystemService || incident.severity == .low { return steps }
        }

        if incident.severity >= .elevated {
            if incident.signals.contains(where: { $0.kind == .destinationTransfer }) {
                let targets = Set(incident.events.lazy.compactMap { event -> TransferDestinationKind? in
                    guard let transfer = event.transferObservation, !transfer.isApprovedDestination else { return nil }
                    return transfer.destinationKind
                })
                if targets.contains(.removableMedia) || targets.contains(.systemBackup) {
                    steps.append(.init(
                        kind: .reviewTransferDrive, symbolName: "externaldrive",
                        englishTitle: "Verify the drive and backup activity",
                        polishTitle: "Sprawdź dysk i kopie zapasowe",
                        englishDetail: "Compare the destination with your expected drive and backup schedule. Check for a copy before approving the drive.",
                        polishDetail: "Porównaj cel z oczekiwanym dyskiem i harmonogramem kopii zapasowych. Przed zatwierdzeniem dysku sprawdź, czy powstała kopia.",
                        destinationTab: .transfers
                    ))
                }
                if targets.contains(.networkShare) {
                    steps.append(.init(
                        kind: .reviewTransferShare, symbolName: "network",
                        englishTitle: "Review network share access",
                        polishTitle: "Sprawdź dostęp do udziału sieciowego",
                        englishDetail: "Verify the share and its permissions. Check server logs for file creation and subsequent access.",
                        polishDetail: "Zweryfikuj udział i jego uprawnienia. Sprawdź w dziennikach serwera, czy plik utworzono i kto uzyskał do niego dostęp.",
                        destinationTab: nil
                    ))
                }
                if targets.contains(.cloudSyncFolder) {
                    steps.append(.init(
                        kind: .reviewTransferSync, symbolName: "icloud",
                        englishTitle: "Verify cloud sync and sharing history",
                        polishTitle: "Sprawdź historię synchronizacji i udostępniania",
                        englishDetail: "Check the provider’s activity log and sharing links. A local sync folder does not confirm an upload.",
                        polishDetail: "Sprawdź dziennik aktywności dostawcy i linki udostępniania. Lokalny katalog synchronizacji nie potwierdza wysłania pliku.",
                        destinationTab: nil
                    ))
                }
            }
            steps += credentialSteps(exposedVaults, exposedIDs: exposedIDs, hasSSHAgentTouch: hasSSHAgentTouch,
                                     priorityVaults: incident.severity == .high ? observedVaults : [])
        }

        steps += diagnosticSteps(incident, signatures: signatures)
        return steps
    }

    private static func credentialSteps(
        _ exposedVaults: [IncidentInvestigation.AffectedVaultRecord], exposedIDs: Set<String>, hasSSHAgentTouch: Bool,
        priorityVaults: Set<String>
    ) -> [IncidentInvestigation.RecoveryStep] {
        var steps: [IncidentInvestigation.RecoveryStep] = []
        if exposedIDs.contains("shell.ssh") || hasSSHAgentTouch {
            steps.append(
                IncidentInvestigation.RecoveryStep(
                    kind: .rotateSSHAndAgent,
                    symbolName: "terminal.fill",
                    englishTitle: priorityVaults.contains("shell.ssh") ? "Prioritize SSH key review" : "Review SSH activity",
                    polishTitle: priorityVaults.contains("shell.ssh") ? "Pilnie sprawdź klucze SSH" : "Sprawdź aktywność SSH",
                    englishDetail: "Check recent logins and agent use. If key exposure is likely, verify replacement access before revoking affected keys on servers and Git hosts.",
                    polishDetail: "Sprawdź logowania i użycie agenta. Jeśli mogło dojść do ujawnienia kluczy, sprawdź dostęp zastępczy przed unieważnieniem kluczy na serwerach i w usługach Git.",
                    destinationTab: .vaults
                )
            )
        }

        let cloudTokenIDs: Set<String> = [
            "shell.aws", "shell.azure", "shell.cloudkube", "shell.gcloud", "shell.kube",
            "shell.tokens", "shell.ai_agents", "shell.cloud_clis", "shell.gnupg"
        ]
        let hitCloudVaults = exposedVaults.filter { cloudTokenIDs.contains($0.vaultID) }
        if !hitCloudVaults.isEmpty {
            let enList = hitCloudVaults.map { $0.localizedName(lang: .english) }.joined(separator: ", ")
            let plList = hitCloudVaults.map { $0.localizedName(lang: .polish) }.joined(separator: ", ")
            steps.append(
                IncidentInvestigation.RecoveryStep(
                    kind: .rotateCloudAndTokens,
                    symbolName: "key.horizontal.fill",
                    englishTitle: priorityVaults.isDisjoint(with: cloudTokenIDs) ? "Review provider audit logs" : "Prioritize cloud and API credential review",
                    polishTitle: priorityVaults.isDisjoint(with: cloudTokenIDs) ? "Sprawdź dzienniki dostawców" : "Pilnie sprawdź poświadczenia chmury i API",
                    englishDetail: "Check for unfamiliar API calls involving \(enList). Revoke and replace credentials if exposure is likely.",
                    polishDetail: "Sprawdź nietypowe wywołania API dotyczące: \(plList). Jeśli ujawnienie jest prawdopodobne, unieważnij i wymień poświadczenia.",
                    destinationTab: .vaults
                )
            )
        }

        let browserVaults = exposedVaults.filter { $0.vaultCategory == .browser }
        if !browserVaults.isEmpty {
            let enBrowsers = browserVaults.map { $0.localizedName(lang: .english) }.joined(separator: ", ")
            let plBrowsers = browserVaults.map { $0.localizedName(lang: .polish) }.joined(separator: ", ")
            steps.append(
                IncidentInvestigation.RecoveryStep(
                    kind: .revokeBrowserSessions,
                    symbolName: "globe",
                    englishTitle: "Review browser sessions and saved passwords",
                    polishTitle: "Sprawdź sesje przeglądarki i zapisane hasła",
                    englishDetail: "Review sessions on critical accounts used in \(enBrowsers). If exposure is likely, invalidate active sessions at the provider and change affected passwords.",
                    polishDetail: "Sprawdź sesje ważnych kont używanych w: \(plBrowsers). Jeśli ujawnienie jest prawdopodobne, unieważnij sesje u dostawcy i zmień zagrożone hasła.",
                    destinationTab: nil
                )
            )
        }

        let mailVaults = exposedVaults.filter { $0.vaultCategory == .mailClient }
        if !mailVaults.isEmpty {
            let enMail = mailVaults.map { $0.localizedName(lang: .english) }.joined(separator: ", ")
            let plMail = mailVaults.map { $0.localizedName(lang: .polish) }.joined(separator: ", ")
            steps.append(
                IncidentInvestigation.RecoveryStep(
                    kind: .reviewMailAccounts,
                    symbolName: "envelope.badge.shield.half.filled",
                    englishTitle: "Review mail sessions, forwarding rules, and recent reset/2FA emails",
                    polishTitle: "Sprawdź sesje poczty, reguły przekazywania oraz ostatnie wiadomości 2FA",
                    englishDetail: "Check active sessions, auto-forwarding/filter rules, and recent password-reset or verification messages in \(enMail); revoke IMAP/OAuth tokens if exposure is likely.",
                    polishDetail: "Sprawdź aktywne sesje, reguły przekazywania/filtrów oraz ostatnie wiadomości weryfikacyjne i resetowania haseł w: \(plMail); unieważnij tokeny IMAP/OAuth w razie podejrzenia wycieku.",
                    destinationTab: nil
                )
            )
        }

        let messagingIDs: Set<String> = ["pm.telegram", "pm.discord", "system.messages"]
        let messagingVaults = exposedVaults.filter { messagingIDs.contains($0.vaultID) }
        if !messagingVaults.isEmpty {
            let enMsg = messagingVaults.map { $0.localizedName(lang: .english) }.joined(separator: ", ")
            let plMsg = messagingVaults.map { $0.localizedName(lang: .polish) }.joined(separator: ", ")
            steps.append(
                IncidentInvestigation.RecoveryStep(
                    kind: .reviewMessagingSessions,
                    symbolName: "message.badge.filled.fill",
                    englishTitle: "Review linked messaging devices and recent 2FA codes",
                    polishTitle: "Sprawdź połączone urządzenia komunikatorów i ostatnie kody 2FA",
                    englishDetail: "Check active sessions/devices in \(enMsg) and verify no account recovery or verification codes were used without your knowledge.",
                    polishDetail: "Sprawdź aktywne sesje i urządzenia w: \(plMsg) oraz upewnij się, że kody weryfikacyjne nie zostały użyte bez Twojej wiedzy.",
                    destinationTab: nil
                )
            )
        }

        let otherVaults = exposedVaults.filter {
            $0.vaultCategory != .browser
                && $0.vaultCategory != .mailClient
                && $0.vaultCategory != .agentWorkspace
                && !cloudTokenIDs.contains($0.vaultID)
                && $0.vaultID != "shell.ssh"
                && !messagingIDs.contains($0.vaultID)
        }
        if !otherVaults.isEmpty {
            let enOther = otherVaults.map { $0.localizedName(lang: .english) }.joined(separator: ", ")
            let plOther = otherVaults.map { $0.localizedName(lang: .polish) }.joined(separator: ", ")
            steps.append(
                IncidentInvestigation.RecoveryStep(
                    kind: .rotateVaultOrWalletSecrets,
                    symbolName: "lock.rotation",
                    englishTitle: "Review affected vaults",
                    polishTitle: "Sprawdź dotknięte sejfy",
                    englishDetail: "Assess sensitive records stored in \(enOther) and rotate passwords, keys, or wallet material that may have been read while unlocked.",
                    polishDetail: "Oceń wrażliwe dane przechowywane w: \(plOther) oraz wymień hasła, klucze lub klucze portfeli, które mogły zostać odczytane.",
                    destinationTab: .vaults
                )
            )
        }

        return steps
    }

    private static func diagnosticSteps(
        _ incident: BehavioralIncident, signatures: [IncidentInvestigation.SignatureSummaryRecord]
    ) -> [IncidentInvestigation.RecoveryStep] {
        var steps: [IncidentInvestigation.RecoveryStep] = []
        let hasUnverifiedOrFlaggedCode = signatures.contains {
            !$0.codeSignature.isSigned || !$0.codeSignature.isValid || $0.codeSignature.isAdHoc
                || !$0.suspiciousFlags.isEmpty || $0.supplyChainManager != nil
        } || incident.events.contains {
            $0.threatKind == .hijackedOrTamperedApp || $0.threatKind == .codeInjectionOrFlagAbuse || $0.threatKind == .supplyChainScript
        }
        if hasUnverifiedOrFlaggedCode {
            steps.append(
                IncidentInvestigation.RecoveryStep(
                    kind: .verifySignaturesAndPackages,
                    symbolName: "checkmark.seal.text.page",
                    englishTitle: "Verify application signatures, environment hooks, and package scripts",
                    polishTitle: "Sprawdź podpisy aplikacji, zmienne środowiskowe i skrypty pakietów",
                    englishDetail: "Inspect unsigned/ad-hoc binaries, package-manager install hooks, or runtime injection variables (`DYLD_*`, `NODE_OPTIONS`, `ASKPASS`) and re-check protected app identities.",
                    polishDetail: "Zbadaj niepodpisane pliki wykonywalne, skrypty instalacyjne pakietów lub zmienne wstrzykiwania (`DYLD_*`, `NODE_OPTIONS`, `ASKPASS`) oraz zweryfikuj podpisy aplikacji.",
                    destinationTab: .signatures
                )
            )
        }

        if !incident.isVerifiedSystemService && (
            incident.severity >= .elevated
                || incident.hasDecoyHit
                || incident.hasArchiveActivity
                || incident.hasNetworkObservation
                || hasUnverifiedOrFlaggedCode
                || incident.events.contains(where: { $0.threatKind == .persistenceModification })
        ) {
            steps.append(
                IncidentInvestigation.RecoveryStep(
                    kind: .checkPersistenceAndStartup,
                    symbolName: "clock.badge.exclamationmark",
                    englishTitle: "Check LaunchAgents, login items, and shell startup files",
                    polishTitle: "Sprawdź LaunchAgents, elementy logowania i pliki startowe powłoki",
                    englishDetail: "Review Startup Items for unexpected LaunchAgents, daemons or changes to shell profiles such as `.zshrc` and `.bashrc`.",
                    polishDetail: "W sekcji Autostart sprawdź, czy nie dodano nieznanych usług LaunchAgents, demonów ani zmian w profilach powłoki, np. `.zshrc` i `.bashrc`.",
                    destinationTab: .startup
                )
            )
        }

        steps.append(
            IncidentInvestigation.RecoveryStep(
                kind: .reviewTrustRules,
                symbolName: "checklist",
                englishTitle: "Audit active trust rules",
                polishTitle: "Przejrzyj aktywne reguły zaufania",
                englishDetail: "Confirm no temporary or permanent allow rules grant broader vault access than intended.",
                polishDetail: "Upewnij się, że żadna tymczasowa ani stała reguła zezwalająca nie nadaje szerszego dostępu niż zamierzony.",
                destinationTab: .rules
            )
        )

        return steps
    }
}
