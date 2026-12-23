(() => {
  const translations = {
    "en": {
      "metaTitle": "ThieftBlock — File access monitor for macOS",
      "metaDescription": "ThieftBlock runs in the macOS menu bar. It logs access to selected files and can try to pause a process. It can miss short reads.",
      "nav.why": "Modes",
      "nav.vaults": "Files",
      "nav.incidents": "Incidents",
      "nav.screenshots": "Screenshots",
      "nav.opensource": "Setup",
      "nav.download": "Download",
      "hero.badge": "macOS 14+ · Apple silicon & Intel",
      "hero.title": "Monitor file access on your Mac",
      "hero.subtitle": "ThieftBlock runs in the menu bar. It logs access to selected files and can try to pause an app. An app may read a file before ThieftBlock notices, or between scans.",
      "hero.downloadCta": "Download for macOS (v1.6.0 DMG)",
      "hero.githubCta": "Source on GitHub",
      "demo.severityHeld": "Paused",
      "demo.severityKilled": "End request sent",
      "demo.severityAllowed": "Resumed",
      "demo.factTouched": "File",
      "demo.factState": "Status",
      "demo.factSigning": "Rule",
      "demo.allowBtn": "Allow once",
      "demo.denyBtn": "Deny & terminate",
      "demo.replayBtn": "Next example",
      "demo.caption": "Example only. Try either action to see how the alert changes.",
      "demo.killedBanner": "ThieftBlock asked macOS to end the process.",
      "demo.allowedBanner": "The process can continue.",
      "why.title": "Choose a mode",
      "why.desc": "Start with Watch Only to see which apps normally use your files. Choose Off to stop monitoring.",
      "why.card1Title": "Watch Only",
      "why.card1Desc": "Log activity without interrupting apps.",
      "why.card2Title": "Armed",
      "why.card2Desc": "Try to pause a process your rules don’t allow. You decide whether to resume it or end it.",
      "why.card3Title": "Strict",
      "why.card3Desc": "Try to end the process without asking. You may lose unsaved work.",
      "vaults.title": "What you can watch",
      "vaults.desc": "A vault is a file or folder ThieftBlock watches. Adding one does not encrypt it or change its permissions.",
      "vaults.browsersTitle": "Browser profiles",
      "vaults.browsersDesc": "Cookies and saved logins in browsers such as Safari, Chrome and Firefox.",
      "vaults.passwordsTitle": "Password managers",
      "vaults.passwordsDesc": "Local files used by 1Password, Proton Pass and macOS Keychain.",
      "vaults.shellTitle": "Keys and settings",
      "vaults.shellDesc": "SSH keys, AWS credentials and configuration files such as .npmrc.",
      "vaults.hardeningTitle": "Your own files",
      "vaults.hardeningDesc": "In Vaults, choose a file or folder, such as a project’s .env file.",
      "incidents.version": "Activity · Requires ThieftBlock 1.6.0 or later",
      "incidents.title": "Investigate related alerts",
      "incidents.desc": "If one script targets both SSH keys and browser cookies, Activity can group the events into one incident. That connection is a reason to investigate, not proof that data left your Mac.",
      "incidents.evidenceTitle": "Check the evidence",
      "incidents.evidence": "Choose Investigate to see the timeline, affected files, parent processes and signatures. A command naming a file is different from an observed open.",
      "incidents.reviewTitle": "Track your response",
      "incidents.review": "Review pending decisions and work through the recovery checklist. Marking an incident resolved does not approve an app or resume a process.",
      "incidents.reportTitle": "Share less detail",
      "incidents.report": "History is encrypted on your Mac. Redacted incident reports omit paths and command arguments, but include the whole group, even filtered events. Review the JSON or text before sharing.",
      "shots.title": "Screenshots",
      "shots.logTitle": "Activity",
      "shots.logDesc": "An “Alert only” entry means ThieftBlock did not block access. A change in access time alone cannot identify the reader.",
      "shots.popupTitle": "Paused process",
      "shots.popupDesc": "Choose Details to check the command and target file before deciding whether to resume or end the process.",
      "shots.menuTitle": "Menu bar",
      "shots.menuDesc": "Review recent activity and act on pending decisions without opening the main window.",
      "cta.title": "Install ThieftBlock",
      "cta.desc": "Open the disk image, drag ThieftBlock to Applications and launch it. Click the shield in the menu bar. To monitor more folders, enable Full Disk Access in System Settings under Privacy & Security.",
      "cta.downloadBtn": "Download ThieftBlock-1.6.0-macOS.dmg",
      "cta.sourceBtn": "Source code",
      "footer.download": "Download v1.6.0",
      "footer.github": "GitHub",
      "footer.security": "Security and limits",
      "footer.license": "MIT license"
    },
    "pl": {
      "metaTitle": "ThieftBlock — Monitor dostępu do plików w macOS",
      "metaDescription": "ThieftBlock działa na pasku menu macOS. Rejestruje dostęp do wybranych plików i może próbować wstrzymać proces. Krótki odczyt może pozostać niezauważony.",
      "nav.why": "Tryby",
      "nav.vaults": "Pliki",
      "nav.incidents": "Incydenty",
      "nav.screenshots": "Zrzuty ekranu",
      "nav.opensource": "Instalacja",
      "nav.download": "Pobierz",
      "hero.badge": "macOS 14+ · Apple silicon i Intel",
      "hero.title": "Monitoruj dostęp do plików na Macu",
      "hero.subtitle": "ThieftBlock działa na pasku menu. Rejestruje dostęp do wybranych plików i może próbować wstrzymać aplikację. Aplikacja może odczytać plik przed wykryciem lub między skanami.",
      "hero.downloadCta": "Pobierz na macOS (v1.6.0 DMG)",
      "hero.githubCta": "Kod na GitHubie",
      "demo.severityHeld": "Wstrzymano",
      "demo.severityKilled": "Wysłano żądanie zakończenia",
      "demo.severityAllowed": "Wznowiono",
      "demo.factTouched": "Plik",
      "demo.factState": "Stan",
      "demo.factSigning": "Reguła",
      "demo.allowBtn": "Zezwól raz",
      "demo.denyBtn": "Odmów i zakończ",
      "demo.replayBtn": "Następny przykład",
      "demo.caption": "To tylko przykład. Wybierz działanie, aby zobaczyć zmianę w alercie.",
      "demo.killedBanner": "ThieftBlock wysłał do macOS żądanie zakończenia procesu.",
      "demo.allowedBanner": "Proces może kontynuować pracę.",
      "why.title": "Wybierz tryb",
      "why.desc": "Zacznij od trybu Nadzór, aby sprawdzić, które aplikacje zwykle korzystają z plików. Aby zatrzymać monitorowanie, wybierz tryb Wyłączony.",
      "why.card1Title": "Nadzór",
      "why.card1Desc": "Rejestruj aktywność bez przerywania pracy aplikacji.",
      "why.card2Title": "Uzbrojony",
      "why.card2Desc": "Spróbuj wstrzymać proces, na który nie zezwalają reguły. Ty decydujesz, czy go wznowić, czy zakończyć.",
      "why.card3Title": "Ścisły",
      "why.card3Desc": "Spróbuj zakończyć proces bez pytania. Możesz utracić niezapisane zmiany.",
      "vaults.title": "Co możesz monitorować",
      "vaults.desc": "Sejf to plik lub katalog, który obserwuje ThieftBlock. Dodanie sejfu nie szyfruje danych ani nie zmienia uprawnień.",
      "vaults.browsersTitle": "Profile przeglądarek",
      "vaults.browsersDesc": "Pliki cookie i zapisane dane logowania m.in. w Safari, Chrome i Firefoksie.",
      "vaults.passwordsTitle": "Menedżery haseł",
      "vaults.passwordsDesc": "Lokalne pliki aplikacji 1Password i Proton Pass oraz Pęku kluczy macOS.",
      "vaults.shellTitle": "Klucze i ustawienia",
      "vaults.shellDesc": "Klucze SSH, dane logowania AWS i pliki konfiguracyjne, np. .npmrc.",
      "vaults.hardeningTitle": "Własne pliki",
      "vaults.hardeningDesc": "W sekcji Sejfy wybierz plik lub katalog, np. plik .env projektu.",
      "incidents.version": "Aktywność · Wymaga ThieftBlock 1.6.0 lub nowszego",
      "incidents.title": "Sprawdź powiązane alerty",
      "incidents.desc": "Jeśli jeden skrypt próbuje uzyskać dostęp do kluczy SSH i plików cookie przeglądarki, w Aktywności możesz zobaczyć oba zdarzenia jako jeden incydent. To powód do sprawdzenia, a nie dowód wysłania danych z Maca.",
      "incidents.evidenceTitle": "Sprawdź, co się stało",
      "incidents.evidence": "Wybierz „Analiza”, aby zobaczyć oś czasu, pliki, procesy nadrzędne i podpisy. Wskazanie pliku w poleceniu to nie to samo co wykrycie jego otwarcia.",
      "incidents.reviewTitle": "Śledź postępy",
      "incidents.review": "Podejmij oczekujące decyzje i zaznacz wykonane kroki na liście działań naprawczych. Oznaczenie incydentu jako rozwiązanego nie zatwierdza aplikacji ani nie wznawia procesu.",
      "incidents.reportTitle": "Udostępnij mniej danych",
      "incidents.report": "Historia jest szyfrowana na Macu. Raport incydentu pomija ścieżki i argumenty poleceń, ale obejmuje całą grupę, także zdarzenia ukryte przez filtry. Przed wysłaniem sprawdź plik JSON lub tekstowy.",
      "shots.title": "Zrzuty ekranu",
      "shots.logTitle": "Aktywność",
      "shots.logDesc": "„Tylko alert” oznacza, że ThieftBlock nie zablokował dostępu. Sama zmiana czasu dostępu nie wskazuje, który proces odczytał plik.",
      "shots.popupTitle": "Wstrzymany proces",
      "shots.popupDesc": "Sprawdź polecenie i plik docelowy. Wybierz Szczegóły, aby sprawdzić podstawę alertu przed podjęciem decyzji.",
      "shots.menuTitle": "Pasek menu",
      "shots.menuDesc": "Przeglądaj ostatnią aktywność i podejmuj decyzje bez otwierania głównego okna.",
      "cta.title": "Instalacja ThieftBlock",
      "cta.desc": "Otwórz obraz dysku, przeciągnij ThieftBlock do folderu Aplikacje i uruchom program. Kliknij tarczę na pasku menu. Aby monitorować więcej katalogów, włącz pełny dostęp do dysku w Ustawieniach systemowych w sekcji Prywatność i ochrona.",
      "cta.downloadBtn": "Pobierz ThieftBlock-1.6.0-macOS.dmg",
      "cta.sourceBtn": "Kod źródłowy",
      "footer.download": "Pobierz v1.6.0",
      "footer.github": "GitHub",
      "footer.security": "Bezpieczeństwo i ograniczenia",
      "footer.license": "Licencja MIT"
    }
  };

  const scenarios = [
    {
      chain: "Terminal › zsh › python3",
      pid: "PID 4821",
      path: "python3 backup.py",
      en: {
        headline: "Python opened an SSH key file",
        touched: "~/.ssh/id_ed25519",
        statusHeld: "Process paused",
        signing: "Python isn’t on the allow list"
      },
      pl: {
        headline: "Python otworzył plik klucza SSH",
        touched: "~/.ssh/id_ed25519",
        statusHeld: "Proces wstrzymany",
        signing: "Python nie jest na liście dozwolonych programów"
      }
    },
    {
      chain: "Terminal › zsh › security",
      pid: "PID 7104",
      path: "/usr/bin/security find-generic-password -wa Chrome",
      en: {
        headline: "A command requested a Keychain password",
        touched: "macOS Keychain · Chrome Safe Storage",
        statusHeld: "Process paused",
        signing: "No approval for this request"
      },
      pl: {
        headline: "Polecenie żąda hasła z Pęku kluczy",
        touched: "Pęk kluczy macOS · Chrome Safe Storage",
        statusHeld: "Proces wstrzymany",
        signing: "Brak zgody na to żądanie"
      }
    },
    {
      chain: "Terminal › zsh › cat",
      pid: "PID 9283",
      path: "/bin/cat ~/.aws/credentials",
      en: {
        headline: "A command names the AWS credentials file",
        touched: "~/.aws/credentials",
        statusHeld: "Process paused",
        signing: "No approval for this command"
      },
      pl: {
        headline: "Polecenie wskazuje plik poświadczeń AWS",
        touched: "~/.aws/credentials",
        statusHeld: "Proces wstrzymany",
        signing: "Brak zgody na to polecenie"
      }
    }
  ];

  let currentLang = "en";
  let scenarioIndex = 0;
  let demoState = "held"; // "held" | "killed" | "allowed"

  function detectInitialLang() {
    const params = new URLSearchParams(window.location.search);
    const paramLang = params.get("lang");
    if (paramLang === "pl" || paramLang === "en") return paramLang;

    try {
      const saved = localStorage.getItem("thieftblock_site_lang");
      if (saved === "pl" || saved === "en") return saved;
    } catch (_) {}

    const navLang = (navigator.language || "en").toLowerCase();
    return navLang.startsWith("pl") ? "pl" : "en";
  }

  function applyTranslations(lang) {
    currentLang = lang === "pl" ? "pl" : "en";
    const dict = translations[currentLang];

    document.documentElement.lang = currentLang;
    document.title = dict.metaTitle;
    const metaDesc = document.querySelector('meta[name="description"]');
    if (metaDesc) metaDesc.setAttribute("content", dict.metaDescription);

    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const key = el.getAttribute("data-i18n");
      if (dict[key] !== undefined) {
        el.innerHTML = dict[key];
      }
    });

    document.querySelectorAll(".lang-btn").forEach((btn) => {
      const isActive = btn.getAttribute("data-lang") === currentLang;
      btn.classList.toggle("active", isActive);
      btn.setAttribute("aria-pressed", isActive ? "true" : "false");
    });

    try {
      localStorage.setItem("thieftblock_site_lang", currentLang);
    } catch (_) {}

    renderDemo();
  }

  function renderDemo() {
    const dict = translations[currentLang];
    const sc = scenarios[scenarioIndex];
    const copy = sc[currentLang];

    const card = document.getElementById("demoCard");
    const dot = document.getElementById("demoDot");
    const sevLabel = document.getElementById("demoSeverityLabel");
    const headline = document.getElementById("demoHeadline");
    const chain = document.getElementById("demoChain");
    const pid = document.getElementById("demoPid");
    const path = document.getElementById("demoPath");
    const touched = document.getElementById("demoTouched");
    const statusVal = document.getElementById("demoStatusVal");
    const signing = document.getElementById("demoSigning");
    const actions = document.getElementById("demoActions");
    const result = document.getElementById("demoResult");
    const resultText = document.getElementById("demoResultText");

    card.setAttribute("data-state", demoState);
    headline.textContent = copy.headline;
    chain.textContent = sc.chain;
    pid.textContent = sc.pid;
    path.textContent = sc.path;
    touched.textContent = copy.touched;
    signing.textContent = copy.signing;

    dot.className = "status-dot";
    if (demoState === "held") {
      dot.classList.add("status-dot-warn");
      sevLabel.textContent = dict["demo.severityHeld"];
      statusVal.textContent = copy.statusHeld;
      actions.hidden = false;
      result.hidden = true;
    } else if (demoState === "killed") {
      dot.classList.add("status-dot-crit");
      sevLabel.textContent = dict["demo.severityKilled"];
      statusVal.textContent = dict["demo.killedBanner"];
      actions.hidden = true;
      result.hidden = false;
      resultText.textContent = dict["demo.killedBanner"];
    } else {
      dot.classList.add("status-dot-good");
      sevLabel.textContent = dict["demo.severityAllowed"];
      statusVal.textContent = dict["demo.allowedBanner"];
      actions.hidden = true;
      result.hidden = false;
      resultText.textContent = dict["demo.allowedBanner"];
    }
  }

  function updateClock() {
    const el = document.getElementById("demoTime");
    if (!el) return;
    const now = new Date();
    el.textContent = now.toTimeString().slice(0, 8);
  }

  document.addEventListener("DOMContentLoaded", () => {
    document.querySelectorAll(".lang-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        applyTranslations(btn.getAttribute("data-lang"));
      });
    });

    document.getElementById("btnDemoDeny")?.addEventListener("click", () => {
      demoState = "killed";
      renderDemo();
    });

    document.getElementById("btnDemoAllow")?.addEventListener("click", () => {
      demoState = "allowed";
      renderDemo();
    });

    document.getElementById("btnDemoReplay")?.addEventListener("click", () => {
      scenarioIndex = (scenarioIndex + 1) % scenarios.length;
      demoState = "held";
      updateClock();
      renderDemo();
    });

    // Screenshot lightbox
    const lightbox = document.getElementById("lightbox");
    const lightboxImg = document.getElementById("lightboxImg");
    const closeLightbox = () => {
      if (!lightbox) return;
      lightbox.hidden = true;
      if (lightboxImg) lightboxImg.src = "";
    };

    document.querySelectorAll("[data-lightbox]").forEach((trigger) => {
      trigger.addEventListener("click", () => {
        const src = trigger.getAttribute("data-lightbox");
        if (lightbox && lightboxImg && src) {
          lightboxImg.src = src;
          lightbox.hidden = false;
        }
      });
    });

    document.getElementById("lightboxClose")?.addEventListener("click", closeLightbox);
    lightbox?.addEventListener("click", (e) => {
      if (e.target === lightbox) closeLightbox();
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") closeLightbox();
    });

    updateClock();
    applyTranslations(detectInitialLang());
  });
})();
