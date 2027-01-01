import Combine
import Foundation

public enum ResolvedLanguage: String, Codable, CaseIterable, Equatable, Sendable {
    case english = "en"
    case polish = "pl"

    public var nativeDisplayName: String {
        switch self {
        case .english: return "English"
        case .polish: return "Polski"
        }
    }
}

public enum AppLanguage: String, Codable, CaseIterable, Identifiable, Equatable, Sendable {
    case system = "system"
    case english = "en"
    case polish = "pl"

    public var id: String { rawValue }

    public func resolved(preferredLanguages: [String] = LocalizationManager.macOSPreferredLanguages()) -> ResolvedLanguage {
        switch self {
        case .system:
            return LocalizationManager.detectSystemLanguage(preferredLanguages: preferredLanguages)
        case .english:
            return .english
        case .polish:
            return .polish
        }
    }

    public func pickerTitle(in activeLanguage: ResolvedLanguage, systemDetected: ResolvedLanguage = LocalizationManager.detectSystemLanguage()) -> String {
        switch self {
        case .system:
            switch activeLanguage {
            case .english:
                return "Automatic (macOS — \(systemDetected.nativeDisplayName))"
            case .polish:
                return "Automatyczny (macOS — \(systemDetected.nativeDisplayName))"
            }
        case .english:
            return "English"
        case .polish:
            return "Polski"
        }
    }
}

public final class LocalizationManager: ObservableObject, @unchecked Sendable {
    public static let shared = LocalizationManager()

    private let lock = NSLock()
    private var storedPreference: AppLanguage
    private var storedResolved: ResolvedLanguage

    @Published public private(set) var languagePreference: AppLanguage
    @Published public private(set) var activeLanguage: ResolvedLanguage

    public init(
        initialPreference: AppLanguage = .system,
        preferredLanguages: [String] = LocalizationManager.macOSPreferredLanguages()
    ) {
        let resolved = initialPreference.resolved(preferredLanguages: preferredLanguages)
        self.storedPreference = initialPreference
        self.storedResolved = resolved
        self.languagePreference = initialPreference
        self.activeLanguage = resolved
    }

    public var resolvedLanguage: ResolvedLanguage {
        lock.lock()
        defer { lock.unlock() }
        return storedResolved
    }

    public var preference: AppLanguage {
        lock.lock()
        defer { lock.unlock() }
        return storedPreference
    }

    public func setPreference(
        _ newPreference: AppLanguage,
        preferredLanguages: [String] = LocalizationManager.macOSPreferredLanguages()
    ) {
        let newResolved = newPreference.resolved(preferredLanguages: preferredLanguages)
        lock.lock()
        let changed = (storedPreference != newPreference) || (storedResolved != newResolved)
        storedPreference = newPreference
        storedResolved = newResolved
        lock.unlock()

        guard changed else { return }
        if Thread.isMainThread {
            self.languagePreference = newPreference
            self.activeLanguage = newResolved
        } else {
            DispatchQueue.main.async { [weak self] in
                self?.languagePreference = newPreference
                self?.activeLanguage = newResolved
            }
        }
    }

    /// Reads the ordered macOS preferred languages list (System Settings › General › Language & Region).
    public static func macOSPreferredLanguages() -> [String] {
        if let globalLangs = CFPreferencesCopyAppValue("AppleLanguages" as CFString, kCFPreferencesAnyApplication) as? [String],
           !globalLangs.isEmpty {
            return globalLangs
        }
        return Locale.preferredLanguages
    }

    /// Resolves the highest-priority supported interface language (`pl` vs `en`) from macOS preferred languages.
    public static func detectSystemLanguage(
        preferredLanguages: [String] = macOSPreferredLanguages()
    ) -> ResolvedLanguage {
        for raw in preferredLanguages {
            let tag = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if tag == "pl" || tag.hasPrefix("pl-") || tag.hasPrefix("pl_") {
                return .polish
            }
            if tag == "en" || tag.hasPrefix("en-") || tag.hasPrefix("en_") {
                return .english
            }
        }
        return .english
    }
}

// MARK: - Concise Translation & Polish Pluralization Helper

public enum L10n {
    @inline(__always)
    public static var current: ResolvedLanguage {
        LocalizationManager.shared.resolvedLanguage
    }

    @inline(__always)
    public static var isPolish: Bool {
        current == .polish
    }

    @inline(__always)
    public static func tr(_ en: String, _ pl: String, lang: ResolvedLanguage = LocalizationManager.shared.resolvedLanguage) -> String {
        lang == .polish ? pl : en
    }

    /// Strips Unicode Bidirectional Override/Isolate/Mark scalars (`U+202A`..`U+202E`, `U+2066`..`U+2069`,
    /// `U+200E`, `U+200F`, `U+061C`), zero-width spoofing scalars (`U+200B`..`U+200D`, `U+2060`, `U+FEFF`, `U+00AD`),
    /// and C0/C1 control characters (`CWE-451`). Allocation-free fast path when `text` contains no spoofing scalars.
    public static func sanitizeDisplayText(_ text: String, allowNewlines: Bool = false) -> String {
        @inline(__always)
        func scalarDisposition(_ v: UInt32) -> Int {
            // 0 = keep, 1 = drop, 2 = replace with single space
            if (0x202A...0x202E).contains(v)
                || (0x2066...0x2069).contains(v)
                || v == 0x200E || v == 0x200F || v == 0x061C
                || (0x200B...0x200D).contains(v)
                || v == 0x2060 || v == 0xFEFF || v == 0x00AD {
                return 1
            }
            if v < 0x20 || (0x7F...0x9F).contains(v) {
                if v == 0x0A { return allowNewlines ? 0 : 2 }
                if v == 0x09 { return allowNewlines ? 0 : 2 }
                if v == 0x0D { return allowNewlines ? 1 : 2 }
                return 1
            }
            return 0
        }

        var needsRewrite = false
        for s in text.unicodeScalars where scalarDisposition(s.value) != 0 {
            needsRewrite = true
            break
        }
        guard needsRewrite else { return text }

        var out = String.UnicodeScalarView()
        out.reserveCapacity(text.unicodeScalars.count)
        for s in text.unicodeScalars {
            switch scalarDisposition(s.value) {
            case 0:
                out.append(s)
            case 2:
                out.append(" ")
            default:
                break
            }
        }
        return String(out)
    }

    /// Standard Polish 3-form grammatical pluralization (`1 proces`, `2-4 procesy`, `5+ procesów`).
    public static func polishPlural(_ count: Int, one: String, few: String, many: String) -> String {
        let n = abs(count)
        if n == 1 {
            return one
        }
        let mod10 = n % 10
        let mod100 = n % 100
        if (2...4).contains(mod10) && !(12...14).contains(mod100) {
            return few
        }
        return many
    }

    public static func localizedOperationVerb(_ rawOperation: String, lang: ResolvedLanguage = current) -> String {
        guard lang == .polish else { return rawOperation }
        switch rawOperation.lowercased() {
        case "reads": return "odczytuje"
        case "open file observed": return "zaobserwowano otwarty plik"
        case "access time changed": return "zmiana czasu dostępu"
        case "opens": return "otwiera"
        case "writes", "modifies": return "modyfikuje"
        case "scripts", "executes": return "wykonuje"
        case "queries": return "odpytuje"
        case "connects": return "łączy z"
        case "exports": return "eksportuje"
        case "scrapes": return "przechwytuje"
        case "copy intent": return "zamiar kopiowania"
        case "destination write observed": return "zaobserwowano zapis docelowy"
        case "writable destination observed": return "cel otwarty do zapisu"
        default: return rawOperation
        }
    }

    public static func localizedVaultName(id: String, fallbackName: String, lang: ResolvedLanguage = current) -> String {
        guard lang == .polish else { return fallbackName }
        switch id {
        case "pm.thieftblock":
            return "ThieftBlock (konfiguracja i ochrona)"
        case "browser.firefox_channels":
            return "Firefox (Developer Edition / Nightly)"
        case "browser.chrome_channels":
            return "Google Chrome (Beta / Dev / Canary)"
        case "browser.brave_channels":
            return "Brave Browser (Beta / Nightly)"
        case "browser.edge_channels":
            return "Microsoft Edge (Beta / Dev / Canary)"
        case "mail.apple":
            return "Poczta Apple (Mail)"
        case "pm.keychain":
            return "Pęk kluczy macOS"
        case "pm.applenotes":
            return "Notatki Apple"
        case "pm.secretive":
            return "Secretive (SSH w Secure Enclave)"
        case "pm.sftp_clients":
            return "Zakładki SFTP i FTP (Transmit / Cyberduck / FileZilla)"
        case "pm.cursor":
            return "Magazyn sesji Cursor IDE"
        case "pm.jetbrains":
            return "Magazyn KeePass i Toolbox JetBrains"
        case "system.messages":
            return "Wiadomości macOS i kody 2FA"
        case "wallet.bitcoin":
            return "Portfele Bitcoin Core"
        case "wallet.electrum":
            return "Portfele Electrum"
        case "wallet.exodus":
            return "Portfel Exodus"
        case "wallet.ledger":
            return "Portfel Ledger Live"
        case "wallet.trezor":
            return "Portfel Trezor Suite"
        case "wallet.sparrow":
            return "Portfel Sparrow Wallet"
        case "shell.ssh":
            return "Klucze SSH (.ssh)"
        case "shell.aws":
            return "Poświadczenia AWS i S3 (.aws / .s3cfg)"
        case "shell.azure":
            return "Azure CLI (.azure)"
        case "shell.cloudkube":
            return "Kubernetes i GCloud (.kube / gcloud)"
        case "shell.gnupg":
            return "Klucze GnuPG (.gnupg)"
        case "shell.tokens":
            return "Tokeny rejestrów i Git (.npmrc / .netrc / gh)"
        case "shell.ai_agents":
            return "Tokeny agentów AI i modeli (Claude Code / Codex / HuggingFace)"
        case "shell.cloud_clis":
            return "Tokeny CLI chmury (1Password / Fly / Pulumi / Vercel / Supabase / Wrangler / Stripe)"
        case "shell.history":
            return "Historia poleceń powłoki (.zsh_history / .bash_history)"
        case "canary.honeypot":
            return "Pułapka Canary (Honeypot)"
        default:
            return fallbackName
        }
    }

    public static func localizedVaultVendor(_ rawVendor: String, lang: ResolvedLanguage = current) -> String {
        guard lang == .polish else { return rawVendor }
        switch rawVendor {
        case "Apple System Vault": return "Sejf systemowy Apple"
        case "Cloud Infrastructure": return "Infrastruktura chmurowa"
        case "Developer Registries": return "Rejestry deweloperskie"
        case "AI Developer Toolchains": return "Narzędzia deweloperskie AI"
        case "File Transfer Clients": return "Klienty transferu plików"
        case "Interactive Shells": return "Powłoki interaktywne"
        case "ThieftBlock Decoy Sensor": return "Sensor-pułapka ThieftBlock"
        case "Custom Secret Path": return "Własna ścieżka sekretu"
        case "Agent Workspace Boundary": return "Granica obszaru roboczego agenta"
        default: return rawVendor
        }
    }

    public static func localizedPersistenceLocationType(_ rawType: String, lang: ResolvedLanguage = current) -> String {
        guard lang == .polish else { return rawType }
        switch rawType {
        case "User LaunchAgent": return "LaunchAgent użytkownika"
        case "System LaunchAgent": return "LaunchAgent systemowy"
        case "System LaunchDaemon": return "LaunchDaemon systemowy"
        case "Shell Profile": return "Profil powłoki"
        case "Git Config Hook": return "Konfiguracja Git (hooki)"
        case "SSH Authorized Keys": return "Autoryzowane klucze SSH"
        case "Baseline": return "Baza odniesienia"
        default: return rawType
        }
    }

    public static func localizedResolutionNote(_ note: String, lang: ResolvedLanguage = current) -> String {
        if lang == .english {
            switch note {
            case "Zezwolono raz. Oczekiwanie na decyzje dotyczące innych sejfów.":
                return "Allowed once. Waiting for other vault decisions."
            case "Wyciszono regułą alertów":
                return "Muted by alert rule"
            case "Wysłano SIGKILL":
                return "SIGKILL sent"
            case "Strażnik wysłał SIGKILL.":
                return "Watchdog sent SIGKILL."
            case "Pierwotny proces nie jest już wstrzymany.":
                return "Original process no longer held."
            case "Nie potwierdzono wstrzymania procesu; strażnik wysłał SIGKILL.":
                return "Suspension could not be confirmed; watchdog sent SIGKILL."
            case "Proces wznowiono bez zgody po potwierdzonym wstrzymaniu; strażnik wysłał SIGKILL.":
                return "Process resumed without approval after confirmed suspension; watchdog sent SIGKILL."
            default:
                return note
            }
        }
        if note.hasPrefix("Workspace task allowed (") && note.hasSuffix(") — rule added") {
            let inner = note
                .replacingOccurrences(of: "Workspace task allowed (", with: "")
                .replacingOccurrences(of: ") — rule added", with: "")
            let localizedDur = RuleDuration(rawValue: inner)?.localizedTitle(lang: lang) ?? inner
            return "Zezwolono na zadanie w obszarze roboczym (\(localizedDur)) — dodano regułę"
        }
        if note.hasPrefix("Allowed (") && note.hasSuffix(") — process resumed (SIGCONT)") {
            let inner = note
                .replacingOccurrences(of: "Allowed (", with: "")
                .replacingOccurrences(of: ") — process resumed (SIGCONT)", with: "")
            let localizedDur = RuleDuration(rawValue: inner)?.localizedTitle(lang: lang) ?? inner
            return "Dozwolono (\(localizedDur)) — proces wznowiony (SIGCONT)"
        }
        if note.hasPrefix("Allowed (") && note.hasSuffix(") — rule added") {
            let inner = note
                .replacingOccurrences(of: "Allowed (", with: "")
                .replacingOccurrences(of: ") — rule added", with: "")
            let localizedDur = RuleDuration(rawValue: inner)?.localizedTitle(lang: lang) ?? inner
            return "Dozwolono (\(localizedDur)) — dodano regułę"
        }
        if note.hasPrefix("Unattended hold timed out ("), let divider = note.range(of: ") — ") {
            let duration = note[..<divider.lowerBound].dropFirst("Unattended hold timed out (".count)
            let label = note[divider.upperBound...]
            let outcomes: [InterventionOutcome] = [.killSent, .exited, .recycled, .failed, .protectedSystemProcess,
                                                   .activeInputEventTap, .resumeSent, .stopSent]
            if let outcome = outcomes.first(where: { $0.label(.english) == label }) {
                return "Przekroczono limit czasu wstrzymania (\(duration)) — \(outcome.label(.polish))"
            }
        }
        // Historical activity records used this wording.
        if note.hasPrefix("Unattended hold timed out (") && note.hasSuffix(") — terminated (SIGKILL)") {
            let inner = note
                .replacingOccurrences(of: "Unattended hold timed out (", with: "")
                .replacingOccurrences(of: ") — terminated (SIGKILL)", with: "")
            return "Przekroczono limit czasu wstrzymania (\(inner)) — zakończono (SIGKILL)"
        }
        switch note {
        case "Denied & terminated (SIGKILL)":
            return "Odrzucono i zakończono (SIGKILL)"
        case "Denied & permanently blocked (SIGKILL)":
            return "Odrzucono i trwale zablokowano (SIGKILL)"
        case "Process exited before SIGSTOP landed":
            return "Proces zakończył się przed zatrzymaniem SIGSTOP"
        case "Muted by alert rule":
            return "Wyciszono regułą alertów"
        case "Permanently blocked — rule added":
            return "Zablokowano na stałe — dodano regułę"
        case "Allow rule added for future access":
            return "Dodano regułę zezwalającą na przyszły dostęp"
        case "Block rule added for future access":
            return "Dodano regułę blokującą przyszłe próby dostępu"
        case "Resumed — switched to Watch Only":
            return "Wznowiono — przełączono w tryb nadzoru"
        case "Resumed — protection disabled":
            return "Wznowiono — wyłączono ochronę"
        case "Resumed — vault removed":
            return "Wznowiono — usunięto sejf"
        case "Resumed — authorized by updated vault policy":
            return "Wznowiono — autoryzowano po aktualizacji sejfu"
        case "Resumed — active macOS input tap detected":
            return "Wznowiono — wykryto aktywny filtr wejścia macOS"
        case "Allowed once. Waiting for other vault decisions.":
            return "Zezwolono raz. Oczekiwanie na decyzje dotyczące innych sejfów."
        case "SIGKILL sent":
            return "Wysłano SIGKILL"
        case "Watchdog sent SIGKILL.":
            return "Strażnik wysłał SIGKILL."
        case "Original process no longer held.":
            return "Pierwotny proces nie jest już wstrzymany."
        case "Suspension could not be confirmed; watchdog sent SIGKILL.":
            return "Nie potwierdzono wstrzymania procesu; strażnik wysłał SIGKILL."
        case "Process resumed without approval after confirmed suspension; watchdog sent SIGKILL.":
            return "Proces wznowiono bez zgody po potwierdzonym wstrzymaniu; strażnik wysłał SIGKILL."
        default:
            return note
        }
    }

    public static func localizedProcessActorName(_ rawName: String, lang: ResolvedLanguage = current) -> String {
        switch rawName {
        case "External signal sender", "Zewnętrzny nadawca sygnału":
            return tr("External signal sender", "Zewnętrzny nadawca sygnału", lang: lang)
        case "AppleEvent caller", "Nadawca AppleEvent":
            return tr("AppleEvent caller", "Nadawca AppleEvent", lang: lang)
        case "Synthetic UI / Accessibility client", "Klient Dostępności / sztuczne kliknięcie":
            return tr("Synthetic UI / Accessibility client", "Klient Dostępności / sztuczne kliknięcie", lang: lang)
        case "Unknown cause", "Nieznana przyczyna":
            return tr("Unknown cause", "Nieznana przyczyna", lang: lang)
        case "External SIGSTOP sender", "Zewnętrzny nadawca SIGSTOP":
            return tr("External SIGSTOP sender", "Zewnętrzny nadawca SIGSTOP", lang: lang)
        case "Unknown reader", "Nieznany proces":
            return tr("Unknown reader", "Nieznany proces", lang: lang)
        default:
            return rawName
        }
    }

    /// Dynamically localizes stored or live `PolicyDecision.reason` / `AccessEvent.reason` strings so switching
    /// English ↔ Polish immediately re-renders both historical and live Activity rows and forensic reports.
    public static func localizedEventReason(
        _ rawReason: String,
        vaultName: String,
        localizedVault: String,
        lang: ResolvedLanguage = current
    ) -> String {
        if lang == .english {
            switch rawReason {
            case "Zmienił się czas dostępu. Nieznany czytelnik.",
                 "Zmienił się czas dostępu do pliku. Nie udało się ustalić procesu odczytującego.":
                return "Access time changed. Reader unknown."
            case "Zmienił się czas dostępu. Nie potwierdzono odczytu przez wskazany proces.":
                return "Access time changed. The displayed process is only a possible reader."
            default:
                return rawReason
            }
        }
        if rawReason == "Access time changed. Reader unknown."
            || rawReason == "Zmienił się czas dostępu. Nieznany czytelnik." {
            return "Zmienił się czas dostępu do pliku. Nie udało się ustalić procesu odczytującego."
        }
        if rawReason == "Access time changed. The displayed process is only a possible reader." {
            return "Zmienił się czas dostępu. Nie potwierdzono odczytu przez wskazany proces."
        }
        if rawReason == "AWS CLI requested plaintext credential output." {
            return "AWS CLI zażądało wypisania poświadczeń w postaci jawnego tekstu."
        }

        // Separate optional transfer-audit suffix (` Destination: <label> (<conf>). <deliveryNote>.`) if present
        var core = rawReason
        var transferSuffixPL = ""
        if let destRange = core.range(of: " Destination: ") {
            let tail = String(core[destRange.upperBound...])
            core = String(core[..<destRange.lowerBound])
            let translatedTail = tail
                .replacingOccurrences(of: "(high)", with: "(wysoka)")
                .replacingOccurrences(of: "(medium)", with: "(średnia)")
                .replacingOccurrences(of: "(low)", with: "(niska)")
                .replacingOccurrences(
                    of: "Open writable destination descriptor observed; network upload is not directly confirmed",
                    with: "Zaobserwowano otwarty deskryptor zapisu do celu; wysłanie do sieci nie jest bezpośrednio potwierdzone"
                )
                .replacingOccurrences(
                    of: "Open writable descriptor to removable/external volume observed",
                    with: "Zaobserwowano otwarty deskryptor zapisu na nośnik wymienny/zewnętrzny"
                )
            transferSuffixPL = " Cel transferu: \(translatedTail)"
        }

        func replaceVault(_ text: String) -> String {
            guard !vaultName.isEmpty, vaultName != localizedVault else { return text }
            return text.replacingOccurrences(of: vaultName, with: localizedVault)
        }

        let translated: String = {
            if let r = core.range(of: " is not an authorized owner of "), core.hasSuffix(".") {
                let subj = core[..<r.lowerBound]
                let target = replaceVault(String(core[r.upperBound...].dropLast()))
                return "\(subj) nie jest autoryzowanym właścicielem sejfu \(target)."
            }
            if core.hasPrefix("Explicitly blocked by user deny rule for ") && core.hasSuffix(".") {
                let proc = core.dropFirst("Explicitly blocked by user deny rule for ".count).dropLast()
                return "Zablokowano regułą odmowy użytkownika dla procesu \(proc)."
            }
            if core.hasPrefix("Permitted by active trust rule for ") && core.hasSuffix(".") {
                let proc = core.dropFirst("Permitted by active trust rule for ".count).dropLast()
                return "Dozwolono na podstawie aktywnej reguły zaufania dla \(proc)."
            }
            if core.hasPrefix("Permitted by temporary workspace task rule for ") && core.hasSuffix(".") {
                let body = replaceVault(String(core.dropFirst("Permitted by temporary workspace task rule for ".count).dropLast()))
                    .replacingOccurrences(of: " in ", with: " w obszarze ")
                return "Dozwolono tymczasową regułą zadania dla \(body)."
            }
            if let r = core.range(of: " touched decoy canary tripwire "), core.hasSuffix(".") {
                let proc = core[..<r.lowerBound]
                let path = core[r.upperBound...].dropLast()
                return "\(proc) dotknął pliku-pułapki Canary \(path)."
            }
            if let r = core.range(of: " carries dangerous runtime injection/debug flags ("), core.hasSuffix(").") {
                let proc = core[..<r.lowerBound]
                let flags = core[r.upperBound...].dropLast(2)
                return "\(proc) posiada niebezpieczne flagi wstrzykiwania/debugowania (\(flags))."
            }
            if let r = core.range(of: " carries dangerous runtime injection/hook flags ("), core.hasSuffix(").") {
                let proc = core[..<r.lowerBound]
                let flags = core[r.upperBound...].dropLast(2)
                return "\(proc) posiada niebezpieczne flagi wstrzykiwania/hooków (\(flags))."
            }
            if core.hasPrefix("Verified XProtect inspected a ") && core.hasSuffix(" directory read-only.") {
                let target = replaceVault(
                    String(core.dropFirst("Verified XProtect inspected a ".count).dropLast(" directory read-only.".count))
                )
                return "Zweryfikowana usługa XProtect sprawdziła katalog sejfu \(target) w trybie tylko do odczytu."
            }
            if core.hasPrefix("Verified signed owner (") {
                return replaceVault(
                    core.replacingOccurrences(of: "Verified signed owner (", with: "Zweryfikowany podpisany właściciel (")
                        .replacingOccurrences(of: ") for ", with: ") sejfu ")
                )
            }
            if core.hasPrefix("Verified pinned owner binary (") {
                return replaceVault(
                    core.replacingOccurrences(of: "Verified pinned owner binary (", with: "Zweryfikowany przypięty program właściciela (")
                        .replacingOccurrences(of: ") for ", with: ") sejfu ")
                )
            }
            if core.hasPrefix("Authorized CLI tool (") {
                return replaceVault(
                    core.replacingOccurrences(of: "Authorized CLI tool (", with: "Autoryzowane narzędzie CLI (")
                        .replacingOccurrences(of: ") for ", with: ") dla sejfu ")
                )
            }
            if core.hasPrefix("Authorized SSH tool (") {
                return core
                    .replacingOccurrences(of: "Authorized SSH tool (", with: "Autoryzowane narzędzie SSH (")
                    .replacingOccurrences(of: "via SSH_AUTH_SOCK with agent forwarding (-A)", with: "przez SSH_AUTH_SOCK z przekazywaniem agenta (-A)")
                    .replacingOccurrences(of: "via SSH_AUTH_SOCK", with: "przez SSH_AUTH_SOCK")
                    .replacingOccurrences(of: "identity: ", with: "klucz: ")
            }
            if core.hasPrefix("Active data-leak block: ") {
                let rest = replaceVault(String(core.dropFirst("Active data-leak block: ".count)))
                    .replacingOccurrences(of: " is an owner of ", with: " jest właścicielem sejfu ")
                    .replacingOccurrences(of: " but ", with: ", ale ")
                    .replacingOccurrences(of: " attempted to transmit ", with: " próbował przesłać ")
                    .replacingOccurrences(of: " via ", with: " przez ")
                return "Aktywna blokada wycieku danych: \(rest)"
            }
            if core.hasPrefix("Script/command executed by "), let r = core.range(of: " targets protected secret ") {
                let subj = core.dropFirst("Script/command executed by ".count).prefix(while: { _ in true })
                _ = subj
                let actorPart = core["Script/command executed by ".endIndex..<r.lowerBound]
                let pathPart = core[r.upperBound...]
                return "Skrypt lub polecenie uruchomione przez \(actorPart) odwołuje się do chronionego sekretu \(pathPart)"
            }
            if let r = core.range(of: " accessed "), let s = core.range(of: " through symlink alias ") {
                let subj = core[..<r.lowerBound]
                let v = replaceVault(String(core[r.upperBound..<s.lowerBound]))
                let alias = core[s.upperBound...]
                return "\(subj) uzyskał dostęp do sejfu \(v) przez dowiązanie symboliczne \(alias)"
            }
            if let r = core.range(of: " followed workspace link "), let b = core.range(of: " outside workspace boundary ") {
                let subj = core[..<r.lowerBound]
                let linkPart = core[r.upperBound..<b.lowerBound]
                let tail = replaceVault(String(core[b.upperBound...])).replacingOccurrences(of: " to ", with: " do ")
                return "\(subj) podążył za dowiązaniem \(linkPart) poza granicę obszaru roboczego \(tail)"
            }
            if let r = core.range(of: " accessed workspace boundary ") {
                let subj = String(core[..<r.lowerBound])
                    .replacingOccurrences(of: "Process ", with: "Proces ")
                    .replacingOccurrences(of: " under shared plugin host ", with: " pod współdzielonym hostem wtyczek ")
                let tail = replaceVault(String(core[r.upperBound...]))
                    .replacingOccurrences(
                        of: " without an active workspace task approval.",
                        with: " bez aktywnej zgody na zadanie w obszarze roboczym."
                    )
                    .replacingOccurrences(
                        of: " (agent attribution unknown).",
                        with: " (nieznane przypisanie agenta)."
                    )
                    .replacingOccurrences(
                        of: " with ambiguous process ancestry (agent attribution unknown).",
                        with: " z niejednoznacznym drzewem procesów (nieznane przypisanie agenta)."
                    )
                    .replacingOccurrences(of: " via ", with: " przez ")
                return "\(subj) uzyskał dostęp do obszaru roboczego \(tail)"
            }
            if let r = core.range(of: " attempted unauthorized connection to SSH agent socket (") {
                let subj = core[..<r.lowerBound]
                let tail = core[r.upperBound...]
                return "\(subj) podjął nieautoryzowaną próbę połączenia z gniazdem agenta SSH (\(tail)"
            }
            if let r = core.range(of: " attempted unauthorized SSH agent/key operation (") {
                let subj = core[..<r.lowerBound]
                let tail = core[r.upperBound...]
                return "\(subj) podjął nieautoryzowaną operację na agencie/kluczu SSH (\(tail)"
            }
            if core.hasPrefix("Package manager run (") {
                return replaceVault(
                    core.replacingOccurrences(of: "Package manager run (", with: "Proces menedżera pakietów (")
                        .replacingOccurrences(of: ") spawned ", with: ") uruchomił ")
                        .replacingOccurrences(of: " reaching for ", with: " sięgający do sejfu ")
                )
            }
            if core.hasPrefix("Supply-chain script (") || core.hasPrefix("Supply-chain package run (") {
                return replaceVault(
                    core.replacingOccurrences(of: "Supply-chain script (", with: "Skrypt łańcucha dostaw (")
                        .replacingOccurrences(of: "Supply-chain package run (", with: "Pakiet łańcucha dostaw (")
                        .replacingOccurrences(of: ") attempted to access ", with: ") próbował uzyskać dostęp do sejfu ")
                        .replacingOccurrences(of: ") attempted to use ", with: ") próbował użyć ")
                        .replacingOccurrences(of: ") invoked `ssh-add` against SSH agent socket.", with: ") wywołał `ssh-add` wobec gniazda agenta SSH.")
                        .replacingOccurrences(of: ") attempted to scrape clipboard contents via `pbpaste`.", with: ") próbował odczytać zawartość schowka przez `pbpaste`.")
                )
            }
            if let r = core.range(of: " requested a Keychain lookup using `security ") {
                let subj = core[..<r.lowerBound]
                let rest = String(core[r.upperBound...])
                    .replacingOccurrences(
                        of: ". The Apple signature identifies the tool, not the requesting app.",
                        with: ". Podpis Apple identyfikuje narzędzie `security`, a nie aplikację wywołującą."
                    )
                return "\(subj) zażądał odczytu z Pęku kluczy przez `security \(rest)"
            }
            if let r = core.range(of: " invoked `security ") {
                let subj = core[..<r.lowerBound]
                let rest = replaceVault(String(core[r.upperBound...]))
                    .replacingOccurrences(of: "` to extract secrets from ", with: "` w celu pobrania sekretów z sejfu ")
                return "\(subj) wywołał `security \(rest)"
            }
            if let r = core.range(of: " launched an AppleScript password spoofing dialog (") {
                let subj = core[..<r.lowerBound]
                let tail = core[r.upperBound...]
                return "\(subj) uruchomił okno dialogowe AppleScript podszywające się pod pytanie o hasło (\(tail)"
            }
            if let r = core.range(of: " invoked 1Password CLI (`op`) to extract plaintext vault secrets.") {
                let subj = core[..<r.lowerBound]
                return "\(subj) wywołał narzędzie 1Password CLI (`op`) w celu pobrania jawnych sekretów."
            }
            if let r = core.range(of: " requested plaintext GitHub OAuth token output via `gh auth`.") {
                let subj = core[..<r.lowerBound]
                return "\(subj) zażądał wypisania jawnego tokenu GitHub OAuth przez `gh auth`."
            }
            if let r = core.range(of: " requested plaintext cloud access token output via ") {
                let subj = core[..<r.lowerBound]
                let tail = core[r.upperBound...]
                return "\(subj) zażądał wypisania jawnego tokenu dostępowego chmury przez \(tail)"
            }
            if let r = core.range(of: " invoked `gpg ") {
                let subj = core[..<r.lowerBound]
                let tail = replaceVault(String(core[r.upperBound...]))
                    .replacingOccurrences(of: " to export raw private PGP key material from ", with: " w celu eksportu klucza prywatnego PGP z sejfu ")
                return "\(subj) wywołał `gpg \(tail)"
            }
            if let r = core.range(of: " invoked `"), core.hasSuffix("` directly to extract stored Git OAuth/PAT credentials.") {
                let subj = core[..<r.lowerBound]
                let cmd = core[r.upperBound...].dropLast("` directly to extract stored Git OAuth/PAT credentials.".count)
                return "\(subj) wywołał bezpośrednio `\(cmd)` w celu pobrania zapisanych poświadczeń Git OAuth/PAT."
            }
            return replaceVault(core)
        }()

        return translated + transferSuffixPL
    }

    public static func localizedCredentialAuditLabel(id: String, fallback: String, lang: ResolvedLanguage = current) -> String {
        guard lang == .polish else { return fallback }
        switch id {
        case "ssh.dir": return "Katalog SSH (~/.ssh)"
        case "ssh.id_ed25519": return "Klucz prywatny SSH Ed25519"
        case "ssh.id_rsa": return "Klucz prywatny SSH RSA"
        case "ssh.authorized_keys": return "Zaufane klucze SSH (~/.ssh/authorized_keys)"
        case "ssh.config": return "Konfiguracja klienta SSH"
        case "aws.dir": return "Katalog AWS (~/.aws)"
        case "aws.credentials": return "Plik poświadczeń AWS"
        case "s3cfg": return "Poświadczenia S3cmd (~/.s3cfg)"
        case "azure.dir": return "Katalog Azure CLI (~/.azure)"
        case "gnupg.dir": return "Pęk kluczy GnuPG (~/.gnupg)"
        case "kube.dir": return "Katalog Kubernetes (~/.kube)"
        case "kube.config": return "Konfiguracja Kubernetes (~/.kube/config)"
        case "gcloud.dir": return "Katalog Google Cloud (~/.config/gcloud)"
        case "gcloud.adc": return "Google Cloud · application_default_credentials.json"
        case "gcloud.credentials": return "Google Cloud · credentials.db"
        case "gcloud.tokens": return "Google Cloud · access_tokens.db"
        case "terraform": return "Poświadczenia Terraform (credentials.tfrc.json)"
        case "pypirc": return "Tokeny PyPI (~/.pypirc)"
        case "docker": return "Konfiguracja Docker (~/.docker/config.json)"
        case "gh": return "Tokeny GitHub CLI (~/.config/gh/hosts.yml)"
        case "cargo": return "Tokeny Cargo (~/.cargo/credentials.toml)"
        case "cargo.legacy": return "Tokeny Cargo (~/.cargo/credentials)"
        case "gem": return "Poświadczenia RubyGems (~/.gem/credentials)"
        case "composer": return "Poświadczenia Composer (~/.composer/auth.json)"
        case "zsh.history": return "Historia powłoki Zsh (~/.zsh_history)"
        case "zsh.sessions": return "Sesje powłoki Zsh (~/.zsh_sessions)"
        case "bash.history": return "Historia powłoki Bash (~/.bash_history)"
        case "bash.sessions": return "Sesje powłoki Bash (~/.bash_sessions)"
        case "fish.history": return "Historia powłoki Fish (fish_history)"
        case "psql.history": return "Historia PostgreSQL (~/.psql_history)"
        case "mysql.history": return "Historia MySQL (~/.mysql_history)"
        case "node.history": return "Historia Node.js REPL (~/.node_repl_history)"
        case "npmrc": return "Tokeny rejestru npm (~/.npmrc)"
        case "netrc": return "Poświadczenia Netrc (~/.netrc)"
        case "gitcred": return "Tekstowe poświadczenia Git (~/.git-credentials)"
        case "gitconfig": return "Globalna konfiguracja Git (~/.gitconfig)"
        case "pgpass": return "Hasła PostgreSQL (~/.pgpass)"
        case "mycnf": return "Konfiguracja klienta MySQL (~/.my.cnf)"
        case "claude.credentials": return "Poświadczenia Claude Code (~/.claude/.credentials.json)"
        case "codex.auth": return "Tokeny OpenAI Codex (~/.codex/auth.json)"
        case "huggingface.token": return "Token HuggingFace (~/.cache/huggingface/token)"
        case "op.dir": return "Katalog 1Password CLI (~/.config/op)"
        case "fly.config": return "Konfiguracja Fly.io (~/.fly/config.yml)"
        case "pulumi.credentials": return "Poświadczenia Pulumi (~/.pulumi/credentials.json)"
        case "stripe.dir": return "Katalog Stripe CLI (~/.config/stripe)"
        case "supabase.dir": return "Katalog Supabase CLI (~/.config/supabase)"
        case "vercel.auth": return "Tokeny Vercel CLI (com.vercel.cli/auth.json)"
        case "wrangler.config": return "Konfiguracja Cloudflare Wrangler (default.toml)"
        default: return fallback
        }
    }

    public static func localizedCredentialRecommendation(_ raw: String, lang: ResolvedLanguage = current) -> String {
        guard lang == .polish else { return raw }
        if raw.hasPrefix("Locked to owner only (") {
            return raw.replacingOccurrences(of: "Locked to owner only (", with: "Dostęp wyłącznie dla właściciela (")
        }
        if raw == "Not present on disk" {
            return "Brak pliku na dysku"
        }
        return raw
            .replacingOccurrences(of: "Cannot verify permissions or safely follow this path.", with: "Nie można sprawdzić uprawnień ani bezpiecznie otworzyć ścieżki.")
            .replacingOccurrences(of: "Configuration file exceeds 1 MiB safety inspection limit", with: "Plik konfiguracyjny przekracza limit inspekcji bezpieczeństwa 1 MiB")
            .replacingOccurrences(of: "Not owned by the current user", with: "Właścicielem jest inny użytkownik")
            .replacingOccurrences(of: "Unexpected file type", with: "Nieoczekiwany typ pliku")
            .replacingOccurrences(of: "Cannot read configuration", with: "Nie można odczytać konfiguracji")
            .replacingOccurrences(of: "Group/world readable", with: "Odczyt dla grupy/innych")
            .replacingOccurrences(of: "— harden to", with: "— ustaw")
            .replacingOccurrences(of: "Suspicious hardlink count", with: "Podejrzana liczba dowiązań twardych")
            .replacingOccurrences(of: "— possible hardlink alias bypass", with: "— możliwe obejście dowiązaniem")
            .replacingOccurrences(of: "SSH config defines ProxyCommand/LocalCommand execution hook", with: "Konfiguracja SSH definiuje hook ProxyCommand/LocalCommand")
            .replacingOccurrences(of: "SSH config enables ForwardAgent yes (risk of remote agent socket hijacking)", with: "Konfiguracja SSH włącza ForwardAgent yes (ryzyko przejęcia agenta)")
            .replacingOccurrences(of: "authorized_keys contains forced command=/environment= execution option", with: "authorized_keys zawiera wymuszoną opcję command=/environment=")
            .replacingOccurrences(of: "Git config defines suspicious credential.helper / hooksPath / fsmonitor execution hook", with: "Konfiguracja Git definiuje podejrzany hook credential.helper / hooksPath / fsmonitor")
    }

    public static func localizedIdentityIssue(_ raw: String, lang: ResolvedLanguage = current) -> String {
        guard lang == .polish else { return raw }
        switch raw {
        case "Application bundle has no code signature.":
            return "Pakiet aplikacji nie posiada podpisu kryptograficznego."
        case "Cryptographic code signature check failed (binary or framework modified).":
            return "Weryfikacja podpisu kodu nie powiodła się (plik binarny lub biblioteka zmodyfikowana)."
        case "Signed with ad-hoc local identity instead of vendor certificate.":
            return "Podpisano lokalnym podpisem ad-hoc zamiast certyfikatem producenta."
        case "Expected an Apple-signed platform application.":
            return "Oczekiwano aplikacji systemowej podpisanej przez Apple."
        case "Missing Apple Developer Team ID on third-party vault application.":
            return "Brak identyfikatora Apple Developer Team ID w aplikacji sejfu."
        case "Pinned custom owner binary hash changed on disk.":
            return "Skrót przypiętego pliku binarnego właściciela uległ zmianie na dysku."
        default:
            if raw.hasPrefix("Unexpected signing identifier: ") {
                return raw.replacingOccurrences(of: "Unexpected signing identifier: ", with: "Nieoczekiwany identyfikator podpisu: ")
            }
            if raw.hasPrefix("Team ID mismatch: found ") {
                return raw
                    .replacingOccurrences(of: "Team ID mismatch: found ", with: "Niezgodny Team ID: wykryto ")
                    .replacingOccurrences(of: ", expected ", with: ", oczekiwano ")
            }
            return raw
        }
    }
}
