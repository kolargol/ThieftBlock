(() => {
  const translations = {
    en: {
      metaTitle: "ThieftBlock — Free & Open-Source macOS Secrets & Credential Guard",
      metaDescription:
        "Free, open-source macOS menu-bar security guard that stops infostealers, rogue scripts, and supply-chain attacks from stealing browser cookies, password vaults, Keychain, SSH, AWS, and cloud keys.",
      "nav.why": "Why It Matters",
      "nav.vaults": "Protected Vaults",
      "nav.architecture": "How It Works",
      "nav.screenshots": "Screenshots",
      "nav.opensource": "Open Source",
      "nav.download": "Download",

      "hero.badge": "FREE & OPEN SOURCE · SIGNED FOR MACOS 14+ (APPLE SILICON & INTEL)",
      "hero.title": "Stop infostealers before they read a single secret.",
      "hero.subtitle":
        "On macOS, any rogue script, compromised npm package, or infostealer running under your user account can silently read your SSH keys, cloud credentials, browser cookies, and password vaults. ThieftBlock sits silently in your menu bar and freezes unauthorized readers with POSIX <code>SIGSTOP</code> before bytes leave disk.",
      "hero.downloadCta": "Download for macOS (v1.5.5 DMG)",
      "hero.githubCta": "View Source on GitHub",
      "hero.trustFree": "100% Free & Open Source (MIT)",
      "hero.trustSigned": "Apple Developer ID Signed",
      "hero.trustCpu": "< 0.2% Idle CPU · Zero Telemetry",

      "demo.severityHeld": "CRITICAL · HELD",
      "demo.severityKilled": "CRITICAL · STOPPED",
      "demo.severityAllowed": "RESUMED · ONCE",
      "demo.factTouched": "TOUCHED",
      "demo.factState": "STATUS",
      "demo.factSigning": "SIGNING",
      "demo.allowBtn": "ALLOW ONCE (SIGCONT)",
      "demo.denyBtn": "DENY & KILL (SIGKILL)",
      "demo.replayBtn": "Simulate Next Attack →",
      "demo.caption":
        "Interactive preview — click Allow or Deny & Kill to see how ThieftBlock handles real-time secret access.",
      "demo.killedBanner": "Terminated via SIGKILL · 0 bytes exfiltrated.",
      "demo.allowedBanner": "Resumed single PID via SIGCONT · Next run stays protected.",

      "why.kicker": "WHY SECRETS PROTECTION MATTERS",
      "why.title": "macOS protects your disk from other users — not from rogue processes running as you.",
      "why.desc":
        "Every CLI tool, browser extension helper, AI coding agent, or malicious dependency runs with your exact UID permissions. Without process-level identity verification, a single one-liner can exfiltrate years of credentials in milliseconds.",
      "why.card1Title": "Supply-Chain & AI Agent Risk",
      "why.card1Desc":
        "Malicious <code>npm</code>, <code>pip</code>, <code>brew</code>, or <code>cargo</code> post-install hooks — and over-privileged autonomous agents — inherit your shell environment and can silently harvest <code>~/.aws</code>, <code>~/.ssh</code>, and <code>.npmrc</code> tokens.",
      "why.card2Title": "Modern macOS Infostealers",
      "why.card2Desc":
        "Stealers like AMOS and Banshee bypass traditional antivirus by using built-in macOS binaries: <code>security dump-keychain</code>, fake <code>osascript</code> password prompts, and raw reads of Safari, Chrome, and Firefox cookie databases.",
      "why.card3Title": "Sub-Millisecond Living-off-the-Land",
      "why.card3Desc":
        "A simple <code>cat ~/.ssh/id_ed25519</code>, base64-encoded one-liner, symlink alias, or <code>SSH_AUTH_SOCK</code> hijack completes in under a millisecond. Polling scanners miss it completely — ThieftBlock intercepts at fork/exec time.",

      "vaults.kicker": "PROTECTED VAULTS & HARDENING",
      "vaults.title": "Every high-value secret store on your Mac, locked to its verified owner.",
      "vaults.desc":
        "ThieftBlock verifies live Apple cryptographic code signatures, Team IDs, and parent process ancestry so genuine browsers and CLI tools work smoothly while impostors are frozen immediately.",
      "vaults.catBrowsers": "BROWSERS",
      "vaults.browsersTitle": "Safari, Chrome & Firefox",
      "vaults.browsersDesc":
        "Guards cookies, saved login databases, session stores, and profiles against unauthorized readers, <code>DYLD_INSERT_LIBRARIES</code> injection, and remote debugging hijacks.",
      "vaults.catPasswords": "VAULTS & KEYCHAIN",
      "vaults.passwordsTitle": "1Password, Proton Pass & Keychain",
      "vaults.passwordsDesc":
        "Locks password manager containers and macOS Keychain to Apple/vendor Team IDs, while blocking unauthorized <code>security</code> CLI dumps, <code>op</code> scrapes, and fake <code>osascript</code> dialogs.",
      "vaults.catShell": "SHELL & CLOUD KEYS",
      "vaults.shellTitle": "SSH, Cloud & Developer Tokens",
      "vaults.shellDesc":
        "Protects private keys, <code>SSH_AUTH_SOCK</code> agent forwarding, cloud profiles, GnuPG secret key exports, package registry tokens, and any custom project <code>.env</code> paths you add.",
      "vaults.catHardening": "ACTIVE DEFENSE",
      "vaults.hardeningTitle": "Canary Trap, Anti-Hijack & Locks",
      "vaults.hardeningDesc":
        "Includes a realistic decoy canary honeypot, one-click POSIX <code>0700/0600</code> & BSD immutable (<code>uchg</code>) locking, app signature verification, and LaunchAgent/shell-profile persistence monitoring.",
      "vaults.tagCanary": "Canary Honeypot",
      "vaults.tagPersistence": "Persistence Watch",

      "arch.kicker": "NATIVE MACOS ARCHITECTURE",
      "arch.title": "Built in native Swift on Darwin & XNU primitives.",
      "arch.desc":
        "No Electron bloat, no kernel extensions, no cloud dependency. ThieftBlock runs strictly from your macOS menu bar tray with under 0.2% steady-state CPU usage.",
      "arch.l1Title": "XNU EVFILT_PROC Pre-Exec Hold",
      "arch.l1Desc":
        "Intercepts <code>fork/exec</code> events in microseconds and sends <code>SIGSTOP</code> before short-lived tools like <code>cat ~/.ssh/id_ed25519</code> can emit a single byte.",
      "arch.l2Title": "VNode kqueue & libproc FD Audit",
      "arch.l2Desc":
        "Event-driven <code>O_EVTONLY</code> watchers, syscall-delta filtering, and <code>PROC_PIDFDVNODEPATHINFO</code> / <code>AF_UNIX</code> socket attribution catch open handles with near-zero CPU overhead.",
      "arch.l3Title": "Behavioral & Obfuscation Heuristics",
      "arch.l3Desc":
        "Decodes Base64-obfuscated payloads, detects symlink/hardlink bypasses, script-body secret reads, LOLBin exfiltration chains, and debugger attachment (<code>lldb</code> / <code>dtrace</code>).",
      "arch.l4Title": "Cryptographic Identity & EndpointSecurity",
      "arch.l4Desc":
        "Validates live <code>SecCode</code> signatures and Team IDs on every actor — and automatically upgrades to Apple's <code>ES_EVENT_TYPE_AUTH_OPEN</code> kernel pre-open blocking when entitled.",
      "arch.mCpu": "Steady-State Idle CPU",
      "arch.mLeak": "Bytes Leaked Before SIGSTOP",
      "arch.mLocal": "Local Processing · Zero Cloud",
      "arch.mLang": "Native Bilingual macOS UI",

      "shots.kicker": "LIVE INTERFACE",
      "shots.title": "Sleek macOS Control Center & instant verdict popups.",
      "shots.desc":
        "Inspect every process tree, command line, and code signature in real time — or decide Allow / Deny in one click directly from the floating alert card or tray popover.",
      "shots.logTitle": "Live Activity Log & Forensic Inspector",
      "shots.logDesc":
        "Grouped allowed folders, full process ancestry, code-signature inspection, and one-click forensic report copying.",
      "shots.popupTitle": "Real-Time Floating Alert Card",
      "shots.popupDesc":
        "Freezes unauthorized processes via SIGSTOP and lets you Allow Once, Allow Temporarily, or Deny & Kill (SIGKILL) immediately.",

      "cta.kicker": "FREE FOREVER · MIT OPEN SOURCE",
      "cta.title": "Security you can inspect, audit, and own.",
      "cta.desc":
        "ThieftBlock is completely free of charge — no subscriptions, no accounts, no telemetry, and no closed-source black boxes. Download the signed Universal macOS installer or build it directly from source on GitHub.",
      "cta.downloadBtn": "Download ThieftBlock-1.5.5-macOS.dmg",
      "cta.sourceBtn": "github.com/kolargol/ThieftBlock",
      "cta.metaReqs": "Requires macOS 14.0+ (Sonoma / Sequoia / Tahoe) · Universal arm64 & x86_64",
      "cta.metaUpdate": "Signed & SHA-256 verified updates (always waits for your click)",

      "footer.copy": "Free & Open-Source macOS Secrets Guard (MIT License)",
      "footer.download": "Download v1.5.5",
      "footer.github": "GitHub",
      "footer.security": "Security Policy",
      "footer.license": "MIT License"
    },
    pl: {
      metaTitle: "ThieftBlock — Darmowa ochrona sekretów i kluczy macOS (Open Source)",
      metaDescription:
        "Darmowy, otwartoźródłowy strażnik sekretów w pasku menu macOS. Zatrzymuje infostealery, obce skrypty i ataki łańcucha dostaw próbujące wykradać ciasteczka przeglądarek, sejfy haseł, Pęk kluczy oraz klucze SSH i chmury.",
      "nav.why": "Dlaczego to ważne",
      "nav.vaults": "Chronione sejfy",
      "nav.architecture": "Jak to działa",
      "nav.screenshots": "Zrzuty ekranu",
      "nav.opensource": "Open Source",
      "nav.download": "Pobierz",

      "hero.badge": "DARMOWE I OPEN SOURCE · PODPISANE DLA MACOS 14+ (APPLE SILICON I INTEL)",
      "hero.title": "Zatrzymaj infostealery zanim odczytają choć jeden sekret.",
      "hero.subtitle":
        "Na macOS każdy złośliwy skrypt, skompromitowana paczka npm czy infostealer uruchomiony na Twoim koncie może po cichu odczytać klucze SSH, poświadczenia chmury, ciasteczka przeglądarek i sejfy haseł. ThieftBlock działa dyskretnie w pasku menu i natychmiast zamraża nieautoryzowane procesy sygnałem POSIX <code>SIGSTOP</code> zanim dane opuszczą dysk.",
      "hero.downloadCta": "Pobierz dla macOS (v1.5.5 DMG)",
      "hero.githubCta": "Zobacz kod na GitHub",
      "hero.trustFree": "100% darmowe i Open Source (MIT)",
      "hero.trustSigned": "Podpisane Apple Developer ID",
      "hero.trustCpu": "< 0,2% CPU w spoczynku · Zero telemetrii",

      "demo.severityHeld": "KRYTYCZNE · WSTRZYMANO",
      "demo.severityKilled": "KRYTYCZNE · ZABLOKOWANO",
      "demo.severityAllowed": "WZNOWIONO · RAZ",
      "demo.factTouched": "ZASÓB",
      "demo.factState": "STAN",
      "demo.factSigning": "PODPIS",
      "demo.allowBtn": "ZEZWÓL RAZ (SIGCONT)",
      "demo.denyBtn": "ODRZUĆ I ZAKOŃCZ (SIGKILL)",
      "demo.replayBtn": "Symuluj kolejny atak →",
      "demo.caption":
        "Interaktywny podgląd — kliknij Zezwól lub Odrzuć i zakończ, aby zobaczyć jak ThieftBlock reaguje w czasie rzeczywistym.",
      "demo.killedBanner": "Zakończono sygnałem SIGKILL · 0 bajtów wycieku.",
      "demo.allowedBanner": "Wznowiono pojedynczy PID (SIGCONT) · Kolejne uruchomienie nadal chronione.",

      "why.kicker": "DLACZEGO OCHRONA SEKRETÓW JEST KLUCZOWA",
      "why.title": "macOS chroni dysk przed innymi użytkownikami — ale nie przed obcymi procesami działającymi jako Ty.",
      "why.desc":
        "Każde narzędzie CLI, wtyczka, agent AI czy złośliwa zależność działa z pełnymi uprawnieniami Twojego UID. Bez weryfikacji tożsamości procesu jedna linijka w powłoce może w milisekundę wykraść lata zgromadzonych kluczy.",
      "why.card1Title": "Ryzyko łańcucha dostaw i agentów AI",
      "why.card1Desc":
        "Złośliwe skrypty instalacyjne <code>npm</code>, <code>pip</code>, <code>brew</code> czy <code>cargo</code> — oraz nadmiernie uprawnieni agenci AI — dziedziczą środowisko powłoki i mogą po cichu wykradać <code>~/.aws</code>, <code>~/.ssh</code> i tokeny <code>.npmrc</code>.",
      "why.card2Title": "Nowoczesne infostealery na macOS",
      "why.card2Desc":
        "Złośliwe oprogramowanie takie jak AMOS czy Banshee omija klasyczne antywirusy, wykorzystując wbudowane narzędzia macOS: <code>security dump-keychain</code>, fałszywe okna hasła <code>osascript</code> oraz bezpośredni odczyt baz Safari, Chrome i Firefox.",
      "why.card3Title": "Submilisekundowe polecenia powłoki",
      "why.card3Desc":
        "Zwykłe <code>cat ~/.ssh/id_ed25519</code>, zakodowany w Base64 jednolinijkowiec, dowiązanie symboliczne czy przejęcie <code>SSH_AUTH_SOCK</code> trwa ułamek milisekundy. Zwykłe skanery go nie zauważą — ThieftBlock przechwytuje proces już w momencie fork/exec.",

      "vaults.kicker": "CHRONIONE SEJFY I UTWARDZANIE",
      "vaults.title": "Każdy krytyczny magazyn sekretów na Macu przypisany wyłącznie do zweryfikowanego właściciela.",
      "vaults.desc":
        "ThieftBlock weryfikuje na żywo podpisy kryptograficzne Apple, identyfikatory Team ID oraz drzewo procesów nadrzędnych, dzięki czemu legalne przeglądarki i narzędzia CLI działają płynnie, a podszywające się procesy są natychmiast zamrażane.",
      "vaults.catBrowsers": "PRZEGLĄDARKI",
      "vaults.browsersTitle": "Safari, Chrome i Firefox",
      "vaults.browsersDesc":
        "Chroni ciasteczka, bazy zapisanych haseł, sesje i profile przed nieautoryzowanym odczytem, wstrzykiwaniem <code>DYLD_INSERT_LIBRARIES</code> oraz flagami zdalnego debugowania.",
      "vaults.catPasswords": "SEJFY I PĘK KLUCZY",
      "vaults.passwordsTitle": "1Password, Proton Pass i Pęk kluczy",
      "vaults.passwordsDesc":
        "Zamyka kontenery menedżerów haseł i Pęk kluczy macOS dla zaufanych zespołów Apple/producentów oraz blokuje zrzuty CLI <code>security</code>, wywołania <code>op</code> i fałszywe okna <code>osascript</code>.",
      "vaults.catShell": "KLUCZE POWŁOKI I CHMURY",
      "vaults.shellTitle": "SSH, Chmura i Tokeny Deweloperskie",
      "vaults.shellDesc":
        "Chroni klucze prywatne, gniazda <code>SSH_AUTH_SOCK</code>, profile chmurowe, eksport tajnych kluczy GnuPG, tokeny rejestrów pakietów oraz dowolne własne pliki <code>.env</code>.",
      "vaults.catHardening": "AKTYWNA OBRONA",
      "vaults.hardeningTitle": "Pułapka Canary, Anti-Hijack i Blokady",
      "vaults.hardeningDesc":
        "Zawiera realistyczną przynętę Canary Honeypot, utwardzanie uprawnień POSIX <code>0700/0600</code> i blokady BSD <code>uchg</code>, weryfikację podpisów aplikacji oraz nadzór autostartu LaunchAgents i profili powłoki.",
      "vaults.tagCanary": "Pułapka Canary",
      "vaults.tagPersistence": "Nadzór autostartu",

      "arch.kicker": "NATYWNA ARCHITEKTURA MACOS",
      "arch.title": "Napisany w natywnym Swift na prymitywach Darwin i XNU.",
      "arch.desc":
        "Zero narzutu Electrona, zero rozszerzeń jądra, zero zależności od chmury. ThieftBlock działa wyłącznie z paska menu macOS przy zużyciu procesora poniżej 0,2% w spoczynku.",
      "arch.l1Title": "Wstrzymywanie XNU EVFILT_PROC",
      "arch.l1Desc":
        "Przechwytuje zdarzenia <code>fork/exec</code> w mikrosekundach i wysyła <code>SIGSTOP</code> zanim krótkotrwałe polecenia jak <code>cat ~/.ssh/id_ed25519</code> wypiszą choćby jeden bajt.",
      "arch.l2Title": "VNode kqueue i audyt deskryptorów libproc",
      "arch.l2Desc":
        "Zdarzeniowe czujki <code>O_EVTONLY</code>, filtrowanie delty wywołań systemowych oraz atrybucja <code>PROC_PIDFDVNODEPATHINFO</code> i gniazd <code>AF_UNIX</code> przy niemal zerowym obciążeniu CPU.",
      "arch.l3Title": "Heurystyka behawioralna i deobfuskacja",
      "arch.l3Desc":
        "Dekoduje ładunki zakodowane w Base64, wykrywa obejścia przez dowiązania symboliczne i twarde, odczyt sekretów wewnątrz skryptów, łańcuchy LOLBin oraz podpinanie debuggera (<code>lldb</code> / <code>dtrace</code>).",
      "arch.l4Title": "Tożsamość kryptograficzna i EndpointSecurity",
      "arch.l4Desc":
        "Weryfikuje na żywo podpisy <code>SecCode</code> i Team ID każdego procesu — oraz automatycznie aktywuje blokowanie jądra <code>ES_EVENT_TYPE_AUTH_OPEN</code> po przyznaniu uprawnień.",
      "arch.mCpu": "Zużycie CPU w spoczynku",
      "arch.mLeak": "Bajtów wycieku przed SIGSTOP",
      "arch.mLocal": "Lokalne działanie · Zero chmury",
      "arch.mLang": "Natywny interfejs PL / EN",

      "shots.kicker": "INTERFEJS NA ŻYWO",
      "shots.title": "Eleganckie Centrum sterowania macOS i natychmiastowe powiadomienia.",
      "shots.desc":
        "Analizuj pełne drzewo procesów, wiersz poleceń i podpis kodu w czasie rzeczywistym — albo zdecyduj Zezwól / Odrzuć jednym kliknięciem z pływającego alertu lub zasobnika.",
      "shots.logTitle": "Dziennik dostępu na żywo i inspektor analizy",
      "shots.logDesc":
        "Grupowane foldery dozwolonych odczytów, pełna hierarchia procesów, weryfikacja podpisu kodu oraz kopiowanie raportu jednym kliknięciem.",
      "shots.popupTitle": "Pływająca karta krytycznego alertu",
      "shots.popupDesc":
        "Zamraża nieautoryzowany proces przez SIGSTOP i pozwala natychmiast Zezwolić raz, czasowo lub Odrzucić i zakończyć (SIGKILL).",

      "cta.kicker": "DARMOWE NA ZAWSZE · OPEN SOURCE MIT",
      "cta.title": "Bezpieczeństwo, które możesz sprawdzić, przejrzeć i kontrolować.",
      "cta.desc":
        "ThieftBlock jest całkowicie darmowy — bez abonamentów, bez kont, bez telemetrii i bez zamkniętego kodu. Pobierz podpisany uniwersalny instalator macOS lub zbuduj aplikację samodzielnie ze źródeł na GitHub.",
      "cta.downloadBtn": "Pobierz ThieftBlock-1.5.5-macOS.dmg",
      "cta.sourceBtn": "github.com/kolargol/ThieftBlock",
      "cta.metaReqs": "Wymaga macOS 14.0+ (Sonoma / Sequoia / Tahoe) · Uniwersalny arm64 i x86_64",
      "cta.metaUpdate": "Podpisane aktualizacje z weryfikacją SHA-256 (zawsze czekają na Twoje kliknięcie)",

      "footer.copy": "Darmowy i otwartoźródłowy strażnik sekretów macOS (Licencja MIT)",
      "footer.download": "Pobierz v1.5.5",
      "footer.github": "GitHub",
      "footer.security": "Polityka bezpieczeństwa",
      "footer.license": "Licencja MIT"
    }
  };

  const scenarios = [
    {
      chain: "npm › node › python3",
      pid: "PID 4821",
      path: "/usr/bin/python3 -c \"open('~/.ssh/id_ed25519').read()\"",
      en: {
        headline: "Unauthorized process tried to read SSH Private Keys",
        touched: "SSH Keys · ~/.ssh/id_ed25519",
        statusHeld: "Frozen via SIGSTOP · 0 bytes leaked",
        signing: "Supply-chain child · Not vault owner"
      },
      pl: {
        headline: "Nieautoryzowany proces próbował odczytać klucze prywatne SSH",
        touched: "Klucze SSH · ~/.ssh/id_ed25519",
        statusHeld: "Zamrożony przez SIGSTOP · 0 bajtów wycieku",
        signing: "Proces łańcucha dostaw · Nie jest właścicielem"
      }
    },
    {
      chain: "Terminal › zsh › security",
      pid: "PID 7104",
      path: "/usr/bin/security find-generic-password -wa Chrome",
      en: {
        headline: "CLI scraper attempted macOS Keychain secret extraction",
        touched: "macOS Keychain · Chrome Safe Storage",
        statusHeld: "Frozen via SIGSTOP · Prompt intercepted",
        signing: "Apple Binary · Blocked by Keychain CLI Guard"
      },
      pl: {
        headline: "Narzędzie CLI próbowało wydobyć sekret z Pęku kluczy macOS",
        touched: "Pęk kluczy macOS · Chrome Safe Storage",
        statusHeld: "Zamrożony przez SIGSTOP · Przechwycono polecenie",
        signing: "Binarium Apple · Zablokowane przez strażnika CLI"
      }
    },
    {
      chain: "curl › sh › cat",
      pid: "PID 9283",
      path: "/bin/cat ~/.aws/credentials",
      en: {
        headline: "Rogue shell command reached for AWS Cloud Credentials",
        touched: "AWS & S3cmd · ~/.aws/credentials",
        statusHeld: "Frozen pre-exec via EVFILT_PROC · 0 bytes emitted",
        signing: "Shell pipe child · Unauthorized reader"
      },
      pl: {
        headline: "Obce polecenie powłoki sięgnęło po poświadczenia chmury AWS",
        touched: "AWS i S3cmd · ~/.aws/credentials",
        statusHeld: "Zamrożony przed startem (EVFILT_PROC) · 0 bajtów",
        signing: "Potomek potoku powłoki · Brak uprawnień"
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
