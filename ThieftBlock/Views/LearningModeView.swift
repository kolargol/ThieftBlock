import AppKit
import SwiftUI

struct LearningResetSheet: View {
    @ObservedObject var coordinator: ProtectionCoordinator
    @Binding var isPresented: Bool
    let lang: ResolvedLanguage

    @State private var selectedDuration: LearningDuration = .twentyFourHours
    @State private var keepDenyRules = true
    @State private var errorMessage: String?

    var body: some View {
        let allowRuleCount = coordinator.trustRules.filter { $0.action == .allow && $0.allowedPID == nil }.count
        let denyRuleCount = coordinator.trustRules.filter { $0.action == .deny }.count

        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 10) {
                Image(systemName: "arrow.counterclockwise.circle.fill")
                    .font(.title2)
                    .foregroundStyle(TBTheme.warning)
                Text(
                    L10n.tr(
                        "Reset Rules & Learn from Scratch",
                        "Wyczyść reguły i rozpocznij naukę od nowa",
                        lang: lang
                    )
                )
                .font(.system(size: 17, weight: .bold))
                .foregroundStyle(TBTheme.textPrimary)
            }

            Text(
                L10n.tr(
                    "ThieftBlock will remove your existing custom Allow rules (\(allowRuleCount)), observe vault activity during the selected period without interrupting your work, automatically re-arm protection when finished, and let you choose which verified apps stay permanently trusted.",
                    "ThieftBlock usunie dotychczasowe reguły zezwalające użytkownika (\(allowRuleCount)), będzie obserwować dostęp do sejfów przez wybrany czas bez przerywania pracy, automatycznie uzbroi ochronę po zakończeniu i pozwoli wybrać, które zweryfikowane aplikacje mają pozostać zaufane na stałe.",
                    lang: lang
                )
            )
            .font(.callout)
            .foregroundStyle(TBTheme.textSecondary)
            .fixedSize(horizontal: false, vertical: true)

            VStack(alignment: .leading, spacing: 6) {
                Text(L10n.tr("LEARNING PERIOD", "CZAS TRWANIA NAUKI", lang: lang))
                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                    .foregroundStyle(TBTheme.textMuted)
                Picker(L10n.tr("Learning period", "Czas trwania nauki", lang: lang), selection: $selectedDuration) {
                    ForEach(LearningDuration.allCases) { option in
                        Text(option.localizedTitle(lang: lang)).tag(option)
                    }
                }
                .labelsHidden()
            }

            if denyRuleCount > 0 {
                Toggle(isOn: $keepDenyRules) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(
                            L10n.tr(
                                "Keep existing permanent block (Deny) rules (\(denyRuleCount))",
                                "Zachowaj istniejące stałe reguły blokujące (\(denyRuleCount))",
                                lang: lang
                            )
                        )
                        .font(.system(size: 12.5, weight: .medium))
                        .foregroundStyle(TBTheme.textPrimary)
                        Text(
                            L10n.tr(
                                "Uncheck to wipe both Allow and Deny rules for a completely clean slate.",
                                "Odznacz, aby usunąć zarówno reguły zezwalające, jak i blokujące.",
                                lang: lang
                            )
                        )
                        .font(.caption)
                        .foregroundStyle(TBTheme.textSecondary)
                    }
                }
                .toggleStyle(.checkbox)
            }

            if let errorMessage {
                Text(errorMessage)
                    .font(.caption)
                    .foregroundStyle(TBTheme.critical)
                    .fixedSize(horizontal: false, vertical: true)
            }

            HStack {
                Spacer()
                Button(L10n.tr("Cancel", "Anuluj", lang: lang)) {
                    isPresented = false
                }
                Button(
                    L10n.tr(
                        "Reset Rules & Start Learning",
                        "Wyczyść reguły i uruchom naukę",
                        lang: lang
                    ),
                    role: .destructive
                ) {
                    errorMessage = nil
                    coordinator.requestStartLearningMode(
                        duration: selectedDuration,
                        resetExistingRules: true,
                        keepDenyRules: keepDenyRules,
                        triggerEvent: NSApp.currentEvent
                    ) { approved in
                        if approved {
                            coordinator.selectedTab = .learning
                            isPresented = false
                        } else {
                            errorMessage = L10n.tr(
                                "Authorization failed or was cancelled. Existing rules were kept unchanged.",
                                "Autoryzacja nie powiodła się lub została anulowana. Dotychczasowe reguły pozostały bez zmian.",
                                lang: lang
                            )
                        }
                    }
                }
                .buttonStyle(.borderedProminent)
                .tint(TBTheme.warning)
            }
        }
        .padding(22)
        .frame(width: 520)
        .background(TBTheme.canvas)
    }
}

public struct LearningModeView: View {
    private enum CandidateTierFilter: String, CaseIterable, Identifiable {
        case all
        case verifiedOnly
        case hashPinnedOnly

        var id: String { rawValue }
    }

    @ObservedObject var coordinator: ProtectionCoordinator
    @ObservedObject private var l10n = LocalizationManager.shared
    @State private var selectedDuration: LearningDuration = .twentyFourHours
    @State private var selectedCandidateIDs: Set<String> = []
    @State private var searchText = ""
    @State private var tierFilter: CandidateTierFilter = .all
    @State private var showExcludedUnsafe = false
    @State private var showingResetSheet = false
    @State private var confirmingDiscardAll = false
    @State private var actionErrorMessage: String?

    public init(coordinator: ProtectionCoordinator) {
        self.coordinator = coordinator
    }

    public var body: some View {
        let lang = l10n.activeLanguage
        let session = coordinator.learningSession
        let allEligible = session.eligibleCandidates
        let allExcluded = session.excludedCandidates

        return VStack(alignment: .leading, spacing: 0) {
            headerBar(session: session, eligibleCount: allEligible.count, lang: lang)
                .padding(.horizontal, 24)
                .padding(.top, 24)
                .padding(.bottom, 16)

            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    if let notice = coordinator.lastLearningPromotionNotice {
                        HStack(spacing: 10) {
                            Image(systemName: "checkmark.seal.fill")
                                .foregroundStyle(TBTheme.good)
                            Text(L10n.sanitizeDisplayText(notice))
                                .font(.callout)
                                .foregroundStyle(TBTheme.textPrimary)
                                .fixedSize(horizontal: false, vertical: true)
                            Spacer()
                        }
                        .padding(14)
                        .tbGlassCard(cornerRadius: 12, borderTint: TBTheme.good.opacity(0.35))
                    }

                    if let actionErrorMessage {
                        HStack(spacing: 10) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(TBTheme.critical)
                            Text(actionErrorMessage)
                                .font(.callout)
                                .foregroundStyle(TBTheme.critical)
                                .fixedSize(horizontal: false, vertical: true)
                            Spacer()
                        }
                        .padding(14)
                        .tbGlassCard(cornerRadius: 12, borderTint: TBTheme.critical.opacity(0.35))
                    }

                    switch session.phase {
                    case .inactive:
                        inactiveSetupCard(lang: lang)
                    case .active:
                        activeLearningCard(session: session, eligibleCount: allEligible.count, excludedCount: allExcluded.count, lang: lang)
                        candidateReviewSection(
                            session: session,
                            allEligible: allEligible,
                            isFinalReview: false,
                            lang: lang
                        )
                        if !allExcluded.isEmpty {
                            excludedUnsafeSection(excluded: allExcluded, lang: lang)
                        }
                    case .pendingReview:
                        pendingReviewBannerCard(session: session, allEligible: allEligible, lang: lang)
                        candidateReviewSection(
                            session: session,
                            allEligible: allEligible,
                            isFinalReview: true,
                            lang: lang
                        )
                        if !allExcluded.isEmpty {
                            excludedUnsafeSection(excluded: allExcluded, lang: lang)
                        }
                    }
                }
                .padding(.horizontal, 24)
                .padding(.bottom, 24)
            }
        }
        .onChange(of: session.candidates) { _, updated in
            let validEligibleIDs = Set(updated.lazy.filter(\.isEligible).map(\.id))
            selectedCandidateIDs = selectedCandidateIDs.intersection(validEligibleIDs)
        }
        .sheet(isPresented: $showingResetSheet) {
            LearningResetSheet(coordinator: coordinator, isPresented: $showingResetSheet, lang: lang)
        }
        .confirmationDialog(
            L10n.tr(
                "Discard all \(allEligible.count) learned rule suggestions?",
                "Odrzucić wszystkie propozycje reguł (\(allEligible.count))?",
                lang: lang
            ),
            isPresented: $confirmingDiscardAll,
            titleVisibility: .visible
        ) {
            Button(L10n.tr("Discard Suggestions", "Odrzuć propozycje", lang: lang), role: .destructive) {
                selectedCandidateIDs.removeAll()
                coordinator.dismissLearningReview()
            }
            Button(L10n.tr("Cancel", "Anuluj", lang: lang), role: .cancel) {}
        } message: {
            Text(
                L10n.tr(
                    "No permanent rules will be added. Armed protection remains active.",
                    "Żadne stałe reguły nie zostaną dodane. Uzbrojona ochrona pozostaje aktywna.",
                    lang: lang
                )
            )
        }
    }

    // MARK: - Header

    private func headerBar(session: LearningSessionState, eligibleCount: Int, lang: ResolvedLanguage) -> some View {
        let badge: (title: String, tint: Color) = {
            switch session.phase {
            case .inactive:
                return (L10n.tr("Idle", "Nieaktywny", lang: lang), TBTheme.textMuted)
            case .active:
                return (L10n.tr("Learning Active", "Trwa nauka", lang: lang), TBTheme.accent)
            case .pendingReview:
                return (L10n.tr("Review Ready", "Gotowe do przeglądu", lang: lang), TBTheme.good)
            }
        }()

        let subtitle: String = {
            switch session.phase {
            case .inactive:
                return L10n.tr(
                    "Observe your normal workflow without interruptions, then pick verified vault-scoped apps to trust permanently.",
                    "Obserwuj codzienną pracę bez wyskakujących blokad, a następnie wybierz zweryfikowane aplikacje do stałego zaufania.",
                    lang: lang
                )
            case .active:
                return L10n.tr(
                    "Observing non-owner vault accesses · Eligible rule candidates discovered: \(eligibleCount)",
                    "Obserwowanie dostępów spoza właścicieli sejfów · Wykryte bezpieczne propozycje reguł: \(eligibleCount)",
                    lang: lang
                )
            case .pendingReview:
                return L10n.tr(
                    "Protection is re-armed (\(coordinator.globalMode.localizedShortLabel(lang: lang))). Select only the vault-scoped rules you want to keep permanently.",
                    "Ochrona została ponownie uzbrojona (\(coordinator.globalMode.localizedShortLabel(lang: lang))). Wybierz tylko te reguły, które mają pozostać na stałe.",
                    lang: lang
                )
            }
        }()

        return HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 10) {
                    Text(ControlCenterTab.learning.localizedTitle(lang: lang))
                        .font(.title.bold())
                        .foregroundStyle(TBTheme.textPrimary)
                        .lineLimit(1)
                    ProtectionStatusBadge(title: badge.title, tint: badge.tint)
                }
                Text(subtitle)
                    .font(.callout)
                    .foregroundStyle(TBTheme.textSecondary)
                    .lineLimit(1)
                    .minimumScaleFactor(0.88)
            }

            Spacer(minLength: 10)

            if session.phase == .inactive {
                Button {
                    showingResetSheet = true
                } label: {
                    Label(
                        L10n.tr("Reset Rules & Re-Learn…", "Wyczyść reguły i ucz się…", lang: lang),
                        systemImage: "arrow.counterclockwise"
                    )
                }
                .buttonStyle(.bordered)
            }
        }
    }

    // MARK: - Phase Cards

    private func inactiveSetupCard(lang: ResolvedLanguage) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .top, spacing: 12) {
                Image(systemName: "graduationcap.fill")
                    .font(.title2)
                    .foregroundStyle(TBTheme.accent)
                    .padding(.top, 2)

                VStack(alignment: .leading, spacing: 6) {
                    Text(
                        L10n.tr(
                            "Build a Clean, Least-Privilege Rule Baseline",
                            "Zbuduj bezpieczną bazę reguł o minimalnych uprawnieniach",
                            lang: lang
                        )
                    )
                    .font(.headline)
                    .foregroundStyle(TBTheme.textPrimary)

                    Text(
                        L10n.tr(
                            "During Learning Mode, ThieftBlock temporarily switches enforcement to Watch Only so your daily apps, IDEs, and signed scripts run without interruption. Generic file/network utilities (cat, curl, sqlite3, tar), interactive shells, inline -c/-e scripts, /usr/bin/security password dumps, and unsigned or /tmp binaries are automatically filtered out and can never become broad permanent rules.",
                            "Podczas Trybu nauki ThieftBlock tymczasowo przełącza ochronę w tryb Tylko nadzór, aby codzienne aplikacje, środowiska IDE i podpisane skrypty działały bez przerw. Ogólne narzędzia plikowe i sieciowe (cat, curl, sqlite3, tar), powłoki, skrypty inline (-c/-e), odczyty haseł /usr/bin/security oraz niepodpisane programy z /tmp są automatycznie odrzucane i nigdy nie mogą stać się szerokimi stałymi regułami.",
                            lang: lang
                        )
                    )
                    .font(.callout)
                    .foregroundStyle(TBTheme.textSecondary)
                    .fixedSize(horizontal: false, vertical: true)
                }
            }

            Divider().overlay(TBTheme.hairline)

            HStack(spacing: 12) {
                Text(L10n.tr("Learning duration:", "Czas trwania nauki:", lang: lang))
                    .font(.callout.weight(.medium))
                    .foregroundStyle(TBTheme.textPrimary)

                Picker(L10n.tr("Learning duration", "Czas trwania nauki", lang: lang), selection: $selectedDuration) {
                    ForEach(LearningDuration.allCases) { duration in
                        Text(duration.localizedTitle(lang: lang)).tag(duration)
                    }
                }
                .labelsHidden()
                .frame(width: 240)

                Spacer()

                Button {
                    showingResetSheet = true
                } label: {
                    Text(L10n.tr("Reset Rules & Learn from Scratch…", "Wyczyść reguły i ucz się od nowa…", lang: lang))
                }
                .buttonStyle(.bordered)

                Button {
                    actionErrorMessage = nil
                    coordinator.requestStartLearningMode(
                        duration: selectedDuration,
                        resetExistingRules: false,
                        triggerEvent: NSApp.currentEvent
                    ) { approved in
                        if !approved {
                            actionErrorMessage = L10n.tr(
                                "Could not start Learning Mode. Verify Self-Guard authorization.",
                                "Nie udało się uruchomić Trybu nauki. Sprawdź autoryzację Self-Guard.",
                                lang: lang
                            )
                        }
                    }
                } label: {
                    Label(
                        L10n.tr("Start Learning Mode", "Uruchom Tryb nauki", lang: lang),
                        systemImage: "play.fill"
                    )
                }
                .buttonStyle(.borderedProminent)
            }
        }
        .padding(20)
        .tbGlassCard(cornerRadius: 14)
    }

    private func activeLearningCard(
        session: LearningSessionState,
        eligibleCount: Int,
        excludedCount: Int,
        lang: ResolvedLanguage
    ) -> some View {
        TimelineView(.periodic(from: .now, by: 15)) { context in
            let now = context.date
            let remaining = session.remainingSeconds(at: now)
            let progress = session.progressFraction(at: now)
            let postModeLabel = session.postLearningMode.localizedShortLabel(lang: lang)

            VStack(alignment: .leading, spacing: 12) {
                HStack(alignment: .top, spacing: 12) {
                    Image(systemName: "clock.badge.checkmark")
                        .font(.title2)
                        .foregroundStyle(TBTheme.accent)

                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 8) {
                            Text(
                                L10n.tr(
                                    "Learning Mode in Progress — \(Self.formatRemainingDuration(remaining, lang: lang))",
                                    "Tryb nauki w toku — pozostało \(Self.formatRemainingDuration(remaining, lang: lang))",
                                    lang: lang
                                )
                            )
                            .font(.headline)
                            .foregroundStyle(TBTheme.textPrimary)
                        }

                        Text(
                            L10n.tr(
                                "Use your applications normally. When the timer finishes, ThieftBlock automatically re-arms \(postModeLabel) protection and keeps these candidates ready for your approval.",
                                "Korzystaj normalnie ze swoich aplikacji. Po upływie czasu ThieftBlock automatycznie przywróci tryb \(postModeLabel) i zachowa poniższe propozycje do zatwierdzenia.",
                                lang: lang
                            )
                        )
                        .font(.callout)
                        .foregroundStyle(TBTheme.textSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                    }

                    Spacer(minLength: 8)

                    HStack(spacing: 8) {
                        Button(L10n.tr("Cancel", "Anuluj", lang: lang)) {
                            selectedCandidateIDs.removeAll()
                            coordinator.cancelLearningMode()
                        }
                        .buttonStyle(.bordered)

                        Button {
                            coordinator.endLearningModeAndReview()
                        } label: {
                            Label(
                                L10n.tr("End Now & Review", "Zakończ i przejrzyj", lang: lang),
                                systemImage: "checkmark.circle.fill"
                            )
                        }
                        .buttonStyle(.borderedProminent)
                    }
                    .fixedSize(horizontal: true, vertical: false)
                }

                ProgressView(value: progress)
                    .tint(TBTheme.accent)

                HStack(spacing: 16) {
                    Label(
                        L10n.tr(
                            "Eligible candidates: \(eligibleCount)",
                            "Bezpieczne propozycje: \(eligibleCount)",
                            lang: lang
                        ),
                        systemImage: "checkmark.shield"
                    )
                    .font(.caption.weight(.medium))
                    .foregroundStyle(TBTheme.good)

                    Label(
                        L10n.tr(
                            "Filtered unsafe/broad commands: \(excludedCount)",
                            "Odrzucone szerokie/niebezpieczne polecenia: \(excludedCount)",
                            lang: lang
                        ),
                        systemImage: "shield.lefthalf.filled.slash"
                    )
                    .font(.caption.weight(.medium))
                    .foregroundStyle(TBTheme.textMuted)

                    Spacer()

                    if let endsAt = session.endsAt {
                        Text(
                            L10n.tr("Re-arms at ", "Uzbrojenie o ", lang: lang)
                            + endsAt.formatted(date: .abbreviated, time: .shortened)
                        )
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(TBTheme.textMuted)
                    }
                }
            }
            .padding(18)
            .tbGlassCard(cornerRadius: 14, borderTint: TBTheme.accent.opacity(0.35))
        }
    }

    private func pendingReviewBannerCard(
        session: LearningSessionState,
        allEligible: [LearnedRuleCandidate],
        lang: ResolvedLanguage
    ) -> some View {
        let selectedCount = allEligible.filter { selectedCandidateIDs.contains($0.id) }.count
        let verifiedIDs = Set(allEligible.lazy.filter { $0.identityTier == .verifiedVendorOrApple }.map(\.id))

        return VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .top, spacing: 12) {
                Image(systemName: "checkmark.shield.fill")
                    .font(.title2)
                    .foregroundStyle(TBTheme.good)

                VStack(alignment: .leading, spacing: 4) {
                    Text(
                        L10n.tr(
                            "Learning Period Finished — Protection Re-Armed (\(coordinator.globalMode.localizedShortLabel(lang: lang)))",
                            "Okres nauki zakończony — ochrona ponownie uzbrojona (\(coordinator.globalMode.localizedShortLabel(lang: lang)))",
                            lang: lang
                        )
                    )
                    .font(.headline)
                    .foregroundStyle(TBTheme.textPrimary)

                    Text(
                        allEligible.isEmpty
                            ? L10n.tr(
                                "No additional permanent rules are needed — all observed safe activity was already covered by built-in vault owners or existing rules.",
                                "Nie są wymagane żadne dodatkowe stałe reguły — cała bezpieczna aktywność była już objęta wbudowanymi właścicielami sejfów lub istniejącymi regułami.",
                                lang: lang
                            )
                            : L10n.tr(
                                "Nothing was auto-approved. Review the verified candidates below and select only the apps or hash-pinned scripts that should keep permanent access to their specific vault.",
                                "Nic nie zostało zatwierdzone automatycznie. Przejrzyj poniższe propozycje i zaznacz tylko te aplikacje lub przypięte skrótem skrypty, które mają zachować stały dostęp do konkretnego sejfu.",
                                lang: lang
                            )
                    )
                    .font(.callout)
                    .foregroundStyle(TBTheme.textSecondary)
                    .fixedSize(horizontal: false, vertical: true)
                }

                Spacer(minLength: 8)

                if allEligible.isEmpty {
                    Button(L10n.tr("Done", "Gotowe", lang: lang)) {
                        coordinator.dismissLearningReview()
                    }
                    .buttonStyle(.borderedProminent)
                }
            }

            if !allEligible.isEmpty {
                Divider().overlay(TBTheme.hairline)

                HStack(spacing: 10) {
                    Text(
                        L10n.tr(
                            "Selected: \(selectedCount) of \(allEligible.count)",
                            "Zaznaczono: \(selectedCount) z \(allEligible.count)",
                            lang: lang
                        )
                    )
                    .font(.system(size: 12, weight: .semibold, design: .monospaced))
                    .foregroundStyle(selectedCount > 0 ? TBTheme.accent : TBTheme.textSecondary)

                    if !verifiedIDs.isEmpty {
                        Button(
                            L10n.tr(
                                "Select Verified Apps (\(verifiedIDs.count))",
                                "Zaznacz zweryfikowane aplikacje (\(verifiedIDs.count))",
                                lang: lang
                            )
                        ) {
                            selectedCandidateIDs.formUnion(verifiedIDs)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }

                    if !selectedCandidateIDs.isEmpty {
                        Button(L10n.tr("Clear Selection", "Odznacz wszystko", lang: lang)) {
                            selectedCandidateIDs.removeAll()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }

                    Spacer()

                    Button(L10n.tr("Discard All…", "Odrzuć wszystkie…", lang: lang)) {
                        confirmingDiscardAll = true
                    }
                    .buttonStyle(.bordered)

                    Button {
                        actionErrorMessage = nil
                        coordinator.applySelectedLearnedRules(
                            candidateIDs: selectedCandidateIDs,
                            finishReview: true,
                            triggerEvent: NSApp.currentEvent,
                            onCompletion: { outcome in
                                guard let outcome else {
                                    actionErrorMessage = L10n.tr(
                                        "Could not save selected rules. Verify Self-Guard authorization.",
                                        "Nie udało się zapisać wybranych reguł. Sprawdź autoryzację Self-Guard.",
                                        lang: lang
                                    )
                                    return
                                }
                                if outcome.skippedTamperedOrMissingNames.isEmpty {
                                    selectedCandidateIDs.removeAll()
                                } else {
                                    let remainingIDs = Set(coordinator.learningSession.eligibleCandidates.map(\.id))
                                    selectedCandidateIDs.formIntersection(remainingIDs)
                                }
                            }
                        )
                    } label: {
                        Label(
                            L10n.tr(
                                "Save Permanent Rules (\(selectedCount))",
                                "Zapisz stałe reguły (\(selectedCount))",
                                lang: lang
                            ),
                            systemImage: "lock.shield.fill"
                        )
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(selectedCount == 0)
                }
            }
        }
        .padding(18)
        .tbGlassCard(cornerRadius: 14, borderTint: TBTheme.good.opacity(0.38))
    }

    // MARK: - Candidate Browser Grouped by Vault

    @ViewBuilder
    private func candidateReviewSection(
        session: LearningSessionState,
        allEligible: [LearnedRuleCandidate],
        isFinalReview: Bool,
        lang: ResolvedLanguage
    ) -> some View {
        let verifiedCount = allEligible.filter { $0.identityTier == .verifiedVendorOrApple }.count
        let hashPinnedCount = allEligible.count - verifiedCount
        let trimmedSearch = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        let query = trimmedSearch.lowercased()

        let filtered = allEligible.filter { candidate in
            switch tierFilter {
            case .all: break
            case .verifiedOnly:
                guard candidate.identityTier == .verifiedVendorOrApple else { return false }
            case .hashPinnedOnly:
                guard candidate.identityTier != .verifiedVendorOrApple else { return false }
            }
            guard !query.isEmpty else { return true }
            return candidate.displaySubject.lowercased().contains(query)
                || candidate.executablePath.lowercased().contains(query)
                || (candidate.pinnedScriptPath?.lowercased().contains(query) == true)
                || (candidate.bundleID?.lowercased().contains(query) == true)
                || (candidate.teamID?.lowercased().contains(query) == true)
                || candidate.localizedVaultDisplayName(lang: lang).lowercased().contains(query)
                || candidate.sampleTouchedPath.lowercased().contains(query)
        }

        let groupedVaultIDs: [String] = {
            var seen = Set<String>()
            var ordered: [String] = []
            for item in filtered where seen.insert(item.vaultID).inserted {
                ordered.append(item.vaultID)
            }
            return ordered
        }()

        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Label(
                    isFinalReview
                        ? L10n.tr("Eligible Vault-Scoped Rule Candidates", "Bezpieczne propozycje reguł (ograniczone do sejfu)", lang: lang)
                        : L10n.tr("Discovered Candidates So Far", "Dotychczas wykryte bezpieczne propozycje", lang: lang),
                    systemImage: "checklist.checked"
                )
                .font(.headline)
                .foregroundStyle(TBTheme.textPrimary)

                Spacer()

                if !allEligible.isEmpty {
                    HStack(spacing: 6) {
                        filterPill(
                            title: L10n.tr("All (\(allEligible.count))", "Wszystkie (\(allEligible.count))", lang: lang),
                            selected: tierFilter == .all
                        ) { tierFilter = .all }

                        filterPill(
                            title: L10n.tr("Verified (\(verifiedCount))", "Zweryfikowane (\(verifiedCount))", lang: lang),
                            selected: tierFilter == .verifiedOnly
                        ) { tierFilter = .verifiedOnly }

                        filterPill(
                            title: L10n.tr("Hash-Pinned (\(hashPinnedCount))", "Przypięty skrót (\(hashPinnedCount))", lang: lang),
                            selected: tierFilter == .hashPinnedOnly
                        ) { tierFilter = .hashPinnedOnly }
                    }

                    HStack(spacing: 6) {
                        Image(systemName: "magnifyingglass")
                            .font(.system(size: 11.5))
                            .foregroundStyle(TBTheme.textMuted)
                        TextField(L10n.tr("Filter candidates…", "Filtruj propozycje…", lang: lang), text: $searchText)
                            .textFieldStyle(.plain)
                            .font(.system(size: 11.5, design: .monospaced))
                        if !searchText.isEmpty {
                            Button {
                                searchText = ""
                            } label: {
                                Image(systemName: "xmark.circle.fill")
                                    .foregroundStyle(TBTheme.textMuted)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(.horizontal, 10)
                    .frame(width: 210, height: 30)
                    .background(TBTheme.canvas, in: RoundedRectangle(cornerRadius: 8))
                    .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(TBTheme.glassBorder))
                }
            }

            if allEligible.isEmpty {
                Text(
                    isFinalReview
                        ? L10n.tr(
                            "Zero eligible non-owner accesses were recorded during this learning session.",
                            "W tej sesji nauki nie zarejestrowano żadnych wymagających reguły bezpiecznych dostępów.",
                            lang: lang
                        )
                        : L10n.tr(
                            "No non-owner app candidates recorded yet. Open your usual browsers, mail clients, IDEs, and developer tools.",
                            "Nie zarejestrowano jeszcze żadnych propozycji. Otwórz swoje codzienne aplikacje, pocztę, IDE oraz narzędzia deweloperskie.",
                            lang: lang
                        )
                )
                .font(.system(size: 11.5, design: .monospaced))
                .foregroundStyle(TBTheme.textSecondary)
                .padding(.vertical, 6)
            } else if filtered.isEmpty {
                Text(
                    L10n.tr(
                        "No candidates match the active filter.",
                        "Brak propozycji pasujących do wybranego filtra.",
                        lang: lang
                    )
                )
                .font(.callout)
                .foregroundStyle(TBTheme.textSecondary)
                .padding(.vertical, 6)
            } else {
                LazyVStack(alignment: .leading, spacing: 6) {
                    ForEach(groupedVaultIDs, id: \.self) { vaultID in
                        let vaultItems = filtered.filter { $0.vaultID == vaultID }
                        if let first = vaultItems.first {
                            vaultGroupHeader(first: first, items: vaultItems, lang: lang)
                            ForEach(Array(vaultItems.enumerated()), id: \.element.id) { idx, candidate in
                                candidateRow(
                                    candidate,
                                    showsDivider: idx < vaultItems.count - 1,
                                    lang: lang
                                )
                            }
                        }
                    }
                }
            }
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 16)
        .tbGlassCard(cornerRadius: 14)
    }

    private func filterPill(title: String, selected: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 11, weight: selected ? .bold : .medium, design: .monospaced))
                .foregroundStyle(selected ? TBTheme.accent : TBTheme.textSecondary)
                .padding(.horizontal, 9)
                .padding(.vertical, 4)
                .background(
                    (selected ? TBTheme.accent.opacity(0.14) : Color.secondary.opacity(0.08)),
                    in: Capsule()
                )
        }
        .buttonStyle(.plain)
    }

    private func vaultGroupHeader(
        first: LearnedRuleCandidate,
        items: [LearnedRuleCandidate],
        lang: ResolvedLanguage
    ) -> some View {
        let vaultTitle = L10n.sanitizeDisplayText(first.localizedVaultDisplayName(lang: lang))
        let itemIDs = Set(items.map(\.id))
        let allSelectedInVault = !itemIDs.isEmpty && itemIDs.isSubset(of: selectedCandidateIDs)

        return HStack(spacing: 8) {
            Image(systemName: first.vaultCategory.symbolName)
                .font(.system(size: 11))
                .foregroundStyle(TBTheme.accent)
            Text(vaultTitle.uppercased())
                .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                .tracking(1.0)
                .foregroundStyle(TBTheme.textSecondary)
                .lineLimit(1)
            Rectangle()
                .fill(TBTheme.hairline)
                .frame(height: 1)
            Button(
                allSelectedInVault
                    ? L10n.tr("Clear vault", "Odznacz sejf", lang: lang)
                    : L10n.tr("Select vault (\(items.count))", "Zaznacz sejf (\(items.count))", lang: lang)
            ) {
                if allSelectedInVault {
                    selectedCandidateIDs.subtract(itemIDs)
                } else {
                    selectedCandidateIDs.formUnion(itemIDs)
                }
            }
            .buttonStyle(.link)
            .font(.caption)
        }
        .padding(.top, 12)
        .padding(.bottom, 4)
    }

    private func candidateRow(
        _ candidate: LearnedRuleCandidate,
        showsDivider: Bool,
        lang: ResolvedLanguage
    ) -> some View {
        let isSelected = selectedCandidateIDs.contains(candidate.id)
        let isVerified = (candidate.identityTier == .verifiedVendorOrApple)
        let tierTint: Color = isVerified ? TBTheme.good : TBTheme.warning
        let iconName: String = {
            switch candidate.identityTier {
            case .verifiedVendorOrApple: return "app.badge.checkmark"
            case .hashPinnedScript: return "doc.text.magnifyingglass"
            case .hashPinnedBinary, .none: return "terminal"
            }
        }()
        let vaultLabel = L10n.sanitizeDisplayText(candidate.localizedVaultDisplayName(lang: lang))
        let cleanSubject = L10n.sanitizeDisplayText(candidate.displaySubject)
        let cleanExec = L10n.sanitizeDisplayText(candidate.executablePath)
        let cleanScript = candidate.pinnedScriptPath.map { L10n.sanitizeDisplayText($0) }
        let cleanSigning = L10n.sanitizeDisplayText(candidate.localizedSigningDetail(lang: lang))
        let cleanTarget = L10n.sanitizeDisplayText(candidate.sampleTouchedPath)

        return HStack(alignment: .center, spacing: 12) {
            Toggle(
                "",
                isOn: Binding(
                    get: { isSelected },
                    set: { checked in
                        if checked {
                            selectedCandidateIDs.insert(candidate.id)
                        } else {
                            selectedCandidateIDs.remove(candidate.id)
                        }
                    }
                )
            )
            .toggleStyle(.checkbox)
            .labelsHidden()
            .accessibilityLabel(cleanSubject)

            ZStack {
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .fill((isSelected ? TBTheme.accent : TBTheme.textMuted).opacity(0.13))
                Image(systemName: iconName)
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(isSelected ? TBTheme.accent : TBTheme.textSecondary)
            }
            .frame(width: 34, height: 34)

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 7) {
                    Text(cleanSubject)
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(TBTheme.textPrimary)
                        .lineLimit(1)

                    if candidate.observationCount > 1 {
                        Text("×\(candidate.observationCount)")
                            .font(.system(size: 10, weight: .semibold, design: .monospaced))
                            .foregroundStyle(TBTheme.textMuted)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 1.5)
                            .background(Color.secondary.opacity(0.10), in: Capsule())
                    }

                    if let tier = candidate.identityTier {
                        Text(tier.localizedBadge(lang: lang))
                            .font(.system(size: 10, weight: .medium, design: .monospaced))
                            .foregroundStyle(tierTint)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(tierTint.opacity(0.12), in: Capsule())
                    }

                    Text(L10n.tr("Scope: \(vaultLabel)", "Zakres: \(vaultLabel)", lang: lang))
                        .font(.system(size: 10, weight: .medium, design: .monospaced))
                        .foregroundStyle(TBTheme.textSecondary)
                        .lineLimit(1)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(Color.secondary.opacity(0.09), in: Capsule())
                }

                Text(
                    cleanScript.map { "\(cleanSigning) · \(cleanExec) → \($0)" }
                        ?? "\(cleanSigning) · \(cleanExec)"
                )
                .font(.system(size: 10.5, design: .monospaced))
                .foregroundStyle(TBTheme.textSecondary)
                .lineLimit(1)
                .truncationMode(.middle)

                Text(
                    candidate.sampleCommandPreview.map {
                        "\(L10n.tr("Target", "Cel", lang: lang)): \(cleanTarget) · \(L10n.sanitizeDisplayText($0))"
                    } ?? "\(L10n.tr("Target", "Cel", lang: lang)): \(cleanTarget)"
                )
                .font(.system(size: 10, design: .monospaced))
                .foregroundStyle(TBTheme.textMuted)
                .lineLimit(1)
                .truncationMode(.middle)
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            Button {
                selectedCandidateIDs.remove(candidate.id)
                coordinator.removeLearningCandidate(id: candidate.id)
            } label: {
                Image(systemName: "xmark.circle.fill")
                    .foregroundStyle(TBTheme.textMuted)
            }
            .buttonStyle(.plain)
            .help(L10n.tr("Dismiss this suggestion", "Ukryj tę propozycję", lang: lang))
        }
        .padding(.vertical, 8)
        .contentShape(Rectangle())
        .onTapGesture {
            if isSelected {
                selectedCandidateIDs.remove(candidate.id)
            } else {
                selectedCandidateIDs.insert(candidate.id)
            }
        }
        .overlay(alignment: .bottom) {
            if showsDivider {
                Divider().overlay(TBTheme.hairline)
            }
        }
    }

    // MARK: - Excluded Unsafe / Broad Transparency Card

    private func excludedUnsafeSection(excluded: [LearnedRuleCandidate], lang: ResolvedLanguage) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Button {
                showExcludedUnsafe.toggle()
            } label: {
                HStack(alignment: .top, spacing: 10) {
                    Image(systemName: "shield.lefthalf.filled.slash")
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(TBTheme.warning)
                        .padding(.top, 2)

                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 8) {
                            Text(
                                L10n.tr(
                                    "Excluded Broad or Dangerous Commands (\(excluded.count))",
                                    "Wykluczone zbyt szerokie lub niebezpieczne polecenia (\(excluded.count))",
                                    lang: lang
                                )
                            )
                            .font(.headline)
                            .foregroundStyle(TBTheme.textPrimary)
                        }

                        Text(
                            L10n.tr(
                                "Observed during learning, but blocked from permanent rule selection to prevent vault bypasses.",
                                "Zaobserwowane podczas nauki, lecz zablokowane przed dodaniem na stałe, aby zapobiec obejściu ochrony sejfów.",
                                lang: lang
                            )
                        )
                        .font(.caption)
                        .foregroundStyle(TBTheme.textSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                    }

                    Spacer()

                    HStack(spacing: 4) {
                        Text(showExcludedUnsafe ? L10n.tr("Hide", "Ukryj", lang: lang) : L10n.tr("Inspect", "Pokaż", lang: lang))
                        Image(systemName: showExcludedUnsafe ? "chevron.up" : "chevron.down")
                    }
                    .font(.system(size: 11, weight: .semibold, design: .monospaced))
                    .foregroundStyle(TBTheme.textSecondary)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .background(Color.secondary.opacity(0.10), in: Capsule())
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if showExcludedUnsafe {
                Divider().overlay(TBTheme.hairline)

                LazyVStack(alignment: .leading, spacing: 0) {
                    ForEach(Array(excluded.enumerated()), id: \.element.id) { idx, item in
                        HStack(alignment: .top, spacing: 10) {
                            Image(systemName: "hand.raised.slash.fill")
                                .font(.system(size: 12))
                                .foregroundStyle(TBTheme.warning)
                                .padding(.top, 3)

                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: 6) {
                                    Text(
                                        "\(L10n.sanitizeDisplayText(item.displaySubject)) → \(L10n.sanitizeDisplayText(item.localizedVaultDisplayName(lang: lang)))"
                                    )
                                    .font(.system(size: 12.5, weight: .semibold))
                                    .foregroundStyle(TBTheme.textPrimary)

                                    if item.observationCount > 1 {
                                        Text("×\(item.observationCount)")
                                            .font(.system(size: 10, design: .monospaced))
                                            .foregroundStyle(TBTheme.textMuted)
                                    }
                                }

                                Text(L10n.sanitizeDisplayText(item.executablePath))
                                    .font(.system(size: 10.5, design: .monospaced))
                                    .foregroundStyle(TBTheme.textMuted)
                                    .lineLimit(1)
                                    .truncationMode(.middle)

                                if let reason = item.exclusionReason {
                                    Text(reason.localizedExplanation(lang: lang))
                                        .font(.caption)
                                        .foregroundStyle(TBTheme.warning)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .padding(.vertical, 8)
                        .overlay(alignment: .bottom) {
                            if idx < excluded.count - 1 {
                                Divider().overlay(TBTheme.hairline)
                            }
                        }
                    }
                }
            }
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 14)
        .tbGlassCard(cornerRadius: 14)
    }

    static func formatRemainingDuration(_ seconds: TimeInterval, lang: ResolvedLanguage) -> String {
        let totalMinutes = max(1, Int(ceil(seconds / 60.0)))
        let days = totalMinutes / (24 * 60)
        let hours = (totalMinutes % (24 * 60)) / 60
        let mins = totalMinutes % 60

        if days > 0 {
            return lang == .polish ? "\(days) d \(hours) godz." : "\(days)d \(hours)h"
        }
        if hours > 0 {
            return lang == .polish ? "\(hours) godz. \(mins) min" : "\(hours)h \(mins)m"
        }
        return "\(mins) min"
    }
}
