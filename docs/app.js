(() => {
  const pl = {
    skip: "Przejdź do treści",
    "nav.screenshots": "Przykłady",
    "nav.vaults": "Zakres",
    "nav.why": "Tryby",
    "nav.opensource": "Instalacja",
    "hero.badge": "macOS 14+ · Apple silicon i Intel",
    "hero.title": "Które aplikacje otwierają Twoje pliki?",
    "hero.subtitle": "ThieftBlock działa na pasku menu i monitoruje klucze SSH, profile przeglądarek i lokalne pliki poczty. W trybie uzbrojonym próbuje wstrzymać proces, aby dać Ci czas na sprawdzenie, co go uruchomiło.",
    "hero.downloadCta": "Pobierz na macOS",
    "hero.example": "Zobacz przykłady",
    "hero.limit": "Krótki odczyt może pozostać niezauważony. Proces może odczytać plik między skanami lub zanim uda się go wstrzymać.",
    "hero.githubCta": "Kod na GitHubie",
    "alert.caption": "Polecenie cp wskazuje klucz SSH i dysk T7. Widać zamiar skopiowania pliku, ale nie wiadomo, czy kopia powstała.",
    "shots.title": "Od alertu do szczegółów",
    "shots.logTitle": "Aktywność",
    "shots.logDesc": "Serwer językowy wysłał zapytanie do Pęku kluczy. W szczegółach widać proces i zgodę na czas sesji. Nie wiadomo, czy Pęk kluczy zwrócił hasło.",
    "shots.reviewTitle": "Analiza",
    "shots.reviewDesc": "W tym przykładzie polecenie kopiowania wskazuje plik secrets.txt i niezatwierdzony dysk. Na osi czasu widać osobno polecenie oraz żądania wstrzymania i wznowienia procesu.",
    "shots.menuTitle": "Pasek menu",
    "shots.menuDesc": "Kliknij tarczę na pasku menu, aby zobaczyć ostatnie zdarzenia i oczekujące decyzje. Wybierz „Szczegóły”, żeby sprawdzić polecenie.",
    "shots.guardTitle": "Self-Guard",
    "shots.guardDesc": "Self-Guard zablokował próbę zakończenia ThieftBlock. PID 0 oznacza, że nie udało się ustalić nadawcy.",
    "incidents.evidenceTitle": "Sprawdź powiązane procesy",
    "incidents.evidence": "Aktywność może grupować zdarzenia jednego procesu lub procesów ze wspólnym rodzicem. Rozwiń grupę, aby zobaczyć daty, pliki i wyniki. Przeciągnij krawędź kolumny, aby zmieścić długie nazwy.",
    "incidents.reviewTitle": "Zapisz wynik analizy",
    "incidents.review": "Analiza pokazuje oś czasu, podpisy i listę działań naprawczych. Oznaczenie incydentu jako rozwiązanego nie zatwierdza aplikacji ani nie wznawia procesu. Nowa aktywność jest oznaczona osobno.",
    "incidents.reportTitle": "Udostępnij raport incydentu",
    "incidents.report": "Raporty tekstowe i JSON pomijają ścieżki i argumenty poleceń, ale obejmują całą grupę. Sprawdź treść przed wysłaniem. Pełny eksport Aktywności zawiera więcej szczegółów.",
    "checks.label": "Centrum sterowania",
    "vaults.title": "Co możesz monitorować",
    "vaults.desc": "Sejf grupuje pliki i foldery obserwowane przez ThieftBlock. Dodanie sejfu nie szyfruje danych ani nie zmienia uprawnień.",
    "selfguard.link": "Jak działa Self-Guard",
    "selfguard.label": "Funkcja opcjonalna · Domyślnie wyłączona",
    "selfguard.body": "Self-Guard blokuje niechciane próby zamknięcia ThieftBlock. Gdy proces zostanie wstrzymany lub aplikacja niespodziewanie się zamknie, usługa spróbuje wznowić jej działanie. Jeśli aplikacji brakuje, usługa może ją przywrócić ze zweryfikowanej kopii zapasowej.",
    "selfguard.setup": "Włącz Self-Guard w Ustawieniach. macOS poprosi o zgodę administratora na instalację usługi działającej z uprawnieniami root.",
    "selfguard.limits": "Podczas przywracania aplikacji może wystąpić przerwa w monitorowaniu. Proces z uprawnieniami root może zatrzymać usługę.",
    "selfguard.status": "Sprawdź stan w Ustawieniach",
    "selfguard.active": "Aktywna",
    "selfguard.activeDesc": "Usługa nadzoruje tę aplikację i zweryfikowała kopię zapasową. O monitorowaniu plików nadal decyduje tryb ochrony.",
    "selfguard.paused": "Wstrzymana",
    "selfguard.pausedDesc": "Zamknięcie aplikacji zostało zatwierdzone. Aby wznowić ochronę, otwórz ThieftBlock lub zaloguj się ponownie.",
    "selfguard.degraded": "Ograniczona",
    "selfguard.degradedDesc": "W Ustawieniach wybierz Napraw…, zatwierdź operację jako administrator i sprawdź, czy stan zmienił się na „Aktywna”.",
    "selfguard.auth": "Kiedy będzie potrzebne Touch ID lub hasło?",
    "selfguard.authDesc": "Potwierdź tożsamość przy zamykaniu aplikacji, wyłączaniu Self-Guard lub ochrony oraz przy zmianie trybu Uzbrojony lub Ścisły na Tylko nadzór. Przed usunięciem ThieftBlock wyłącz Self-Guard.",
    "mail.title": "Programy pocztowe",
    "mail.body": "ThieftBlock automatycznie wykrywa lokalne dane siedmiu programów pocztowych. Są to Apple Mail, Proton Mail, Thunderbird, Microsoft Outlook, Spark Mail, Superhuman i MailMate. Każdy sejf poczty domyślnie działa w trybie uzbrojonym. Obowiązuje też globalny tryb ochrony.",
    "mail.review": "W Aktywności wybierz filtr „Poczta”, aby sprawdzić, które procesy otwierały pliki poczty. Po incydencie lista zaleceń przypomni Ci o sprawdzeniu sesji konta, reguł przekazywania poczty i ostatnich wiadomości weryfikacyjnych.",
    "mute.title": "Powtarzające się alerty",
    "mute.body": "Rozwiń grupę w Aktywności, aby zobaczyć poszczególne zdarzenia, także te z nieznanym czytelnikiem. Możesz wyciszyć powiadomienia „tylko alert” dla pliku lub sejfu bez utraty historii. Wstrzymania i blokady nadal wywołują alerty. Wyciszeniami zarządzasz w Regułach.",
    "files.title": "Pliki, dane logowania i reguły",
    "files.body": "Monitoruj klucze SSH, dane logowania AWS, pliki cookie, dostęp do Pęku kluczy i lokalne pliki menedżerów haseł. Możesz też dodać plik .env projektu jako osobny sejf. W Regułach sprawdzisz tymczasowe zgody i usuniesz wyjątki.",
    "agents.title": "Obszary robocze AI",
    "agents.body": "Wybierz folder projektu i zacznij od trybu Nadzór. Jeśli to możliwe, Aktywność rozróżni edytor, agenta, powłokę i proces potomny. Zgodę możesz wydać jednorazowo, na 5 lub 15 minut, godzinę albo sesję. Nie obejmuje ona innych projektów ani osobnych sejfów z danymi logowania. Monitorowanie nie izoluje procesu.",
    "transfers.title": "Dyski zewnętrzne, udziały i synchronizacja",
    "transfers.body": "W sekcji Aktywność → Transfery sprawdzisz możliwe kopie, miejsce docelowe i podstawę oceny pewności. Zapis w lokalnym folderze synchronizacji nie potwierdza wysłania danych. Zatwierdzenie dysku w audycie transferów nie daje dostępu do plików. Samo wykrycie transferu nie zatrzymuje procesu.",
    "permissions.title": "Uprawnienia plików",
    "permissions.body": "Wyświetl tylko ostrzeżenia. Wybierz „Napraw”, sprawdź ścieżkę i proponowane uprawnienia, a następnie potwierdź zmianę dla tego elementu. Naprawa folderu nie zmienia jego zawartości. Osobna operacja zbiorcza obejmuje też pliki wewnątrz własnych sejfów.",
    "startup.title": "Podpisy aplikacji i elementy startowe",
    "startup.body": "Porównaj podpisy obsługiwanych aplikacji z oczekiwanymi. Elementy startowe pokazują zmiany w agentach, demonach i profilach powłoki względem pierwszego skanu. Sprawdź je przed przyjęciem nowego stanu odniesienia.",
    "history.title": "Lokalna historia i prywatność",
    "history.body": "Historia aktywności jest szyfrowana na Macu. Możesz ją zachować przez dzień, trzy dni (domyślnie), tydzień lub bezterminowo. Wyczyszczenie historii nie usuwa oczekujących decyzji ani wyeksportowanych plików.",
    "modes.label": "Ochrona",
    "why.title": "Wybierz tryb",
    "why.desc": "Zacznij od trybu Nadzór, aby sprawdzić, które aplikacje zwykle korzystają z plików. Aby zatrzymać monitorowanie, wybierz tryb Wyłączony.",
    "why.card1Title": "Nadzór",
    "why.card1Desc": "Rejestruje aktywność bez przerywania pracy aplikacji.",
    "why.card2Title": "Uzbrojony",
    "why.card2Desc": "Próbuje wstrzymać proces, na który nie zezwalają reguły. Ty decydujesz, czy go wznowić, czy zakończyć.",
    "why.card3Title": "Ścisły",
    "why.card3Desc": "Próbuje zakończyć proces bez pytania. Możesz utracić niezapisane zmiany.",
    "demo.caption": "Wypróbuj przykład. Przyciski zmieniają tylko podgląd.",
    "demo.factTouched": "Plik",
    "demo.factSigning": "Reguła",
    "demo.allowBtn": "Zezwól raz",
    "demo.denyBtn": "Odmów i zakończ",
    "demo.replayBtn": "Następny przykład",
    "cta.version": "v1.7.1 · macOS 14+",
    "cta.title": "Instalacja ThieftBlock",
    "cta.source": "Przykłady pokazują aplikację zbudowaną z bieżącego kodu. W Twojej wersji niektóre funkcje mogą wyglądać inaczej lub być niedostępne.",
    "cta.downloadBtn": "Pobierz ThieftBlock-1.7.1-macOS.dmg",
    "setup.install": "Otwórz obraz dysku i przeciągnij ThieftBlock do folderu Aplikacje. Uruchom program i kliknij tarczę na pasku menu.",
    "setup.files": "Wybierz pliki w sekcji Sejfy. Aby monitorować więcej folderów, włącz pełny dostęp do dysku w Ustawieniach systemowych → Prywatność i ochrona.",
    "setup.test": "Aby wywołać alert bez używania prawdziwego klucza, ustaw dla przynęty tryb uzbrojony lub ścisły i uruchom autotest w sekcji Ochrona. Przynęta pozostanie włączona.",
    "setup.settings": "W Ustawieniach wybierz, czy aplikacja ma się uruchamiać po zalogowaniu i automatycznie pobierać podpisane aktualizacje. Każda instalacja wymaga Twojej zgody.",
    "setup.guard": "Konfiguracja Self-Guard",
    "footer.security": "Bezpieczeństwo i ograniczenia",
    "footer.license": "Licencja MIT",
    zoom: "Rozmiar oryginalny",
    close: "Zamknij"
  };

  const alt = {
    alert: "Wstrzymane polecenie cp, prywatny klucz SSH i dysk T7",
    activity: "Aktywność z datami zdarzeń i szczegółami zapytania do Pęku kluczy",
    investigation: "Oś czasu incydentu z poleceniem kopiowania na dysk T7",
    menu: "Panel paska menu z oczekującą decyzją i ostatnimi zdarzeniami",
    selfguard: "Alert Self-Guard po zablokowaniu zewnętrznego sygnału zakończenia wysłanego do ThieftBlock.app"
  };
  const byId = id => document.getElementById(id);
  const strings = Array.from(document.querySelectorAll("[data-i18n]"), el => [el, el.textContent]);
  const images = Array.from(document.querySelectorAll("[data-alt]"), img => [img, img.alt]);
  const englishTitle = document.title;
  const description = document.querySelector('meta[name="description"]');
  const englishDescription = description.content;
  const languages = document.querySelectorAll("[data-lang]");
  let polish;

  function initialLanguage() {
    const query = new URLSearchParams(location.search).get("lang");
    if (query === "pl" || query === "en") return query;
    try {
      const saved = localStorage.getItem("thieftblock_site_lang");
      if (saved === "pl" || saved === "en") return saved;
    } catch (error) {
      console.warn("Unable to read language preference", error);
    }
    return navigator.language.startsWith("pl") ? "pl" : "en";
  }

  function translate(lang) {
    polish = lang === "pl";
    document.documentElement.lang = lang;
    document.title = polish ? "ThieftBlock — Monitor dostępu do plików w macOS" : englishTitle;
    description.content = polish ? "Monitoruj dostęp do kluczy SSH, profili przeglądarek i lokalnych danych siedmiu programów pocztowych na Macu. Przeglądaj alerty i możliwe kopie na pasku menu." : englishDescription;
    for (const [el, english] of strings) el.textContent = polish ? pl[el.dataset.i18n] : english;
    for (const [img, english] of images) img.alt = polish ? alt[img.dataset.alt] : english;
    languages.forEach(btn => btn.setAttribute("aria-pressed", btn.dataset.lang === lang));
    renderDemo();
    try {
      localStorage.setItem("thieftblock_site_lang", lang);
    } catch (error) {
      console.warn("Unable to save language preference", error);
    }
  }

  const scenarios = [
    {
      process: "python3", pid: 3652, command: "python3 index_mail.py", file: "~/Library/Mail/V10/MailData/Envelope Index",
      en: "Python opened the Apple Mail message index", pl: "Python otworzył indeks wiadomości Apple Mail"
    },
    {
      process: "python3", pid: 4821, command: "python3 backup.py", file: "~/.ssh/id_ed25519",
      en: "Python opened an SSH key file", pl: "Python otworzył plik klucza SSH"
    },
    {
      process: "security", pid: 7104, command: "/usr/bin/security find-generic-password -wa Chrome", file: "Keychain · Chrome Safe Storage",
      en: "A command requested a Keychain password", pl: "Polecenie żąda hasła z Pęku kluczy"
    },
    {
      process: "cat", pid: 9283, command: "/bin/cat ~/.aws/credentials", file: "~/.aws/credentials",
      en: "A command names the AWS credentials file", pl: "Polecenie wskazuje plik poświadczeń AWS"
    }
  ];
  let example = 0;
  function renderDemo() {
    const item = scenarios[example];
    const state = byId("demoCard").dataset.state;
    const labels = polish
      ? { held: "Wstrzymano", allowed: "Wznowiono", denied: "Wysłano żądanie zakończenia" }
      : { held: "Paused", allowed: "Resumed", denied: "End request sent" };
    byId("demoSeverityLabel").textContent = labels[state];
    byId("demoHeadline").textContent = polish ? item.pl : item.en;
    byId("demoChain").textContent = `Terminal › zsh › ${item.process}`;
    byId("demoPid").textContent = `PID ${item.pid}`;
    byId("demoPath").textContent = item.command;
    byId("demoTouched").textContent = item.file;
    byId("demoSigning").textContent = polish ? "Brak wcześniejszej zgody" : "No prior approval";
    byId("demoActions").hidden = state !== "held";
    byId("demoResult").hidden = state === "held";
    byId("demoResultText").textContent = state === "denied"
      ? (polish ? "ThieftBlock poprosił macOS o zakończenie procesu." : "ThieftBlock asked macOS to end the process.")
      : (polish ? "Proces może kontynuować pracę." : "The process can continue.");
  }

  function decide(state) {
    byId("demoCard").dataset.state = state;
    renderDemo();
    byId(state === "held" ? "btnDemoAllow" : "btnDemoReplay").focus();
  }
  byId("btnDemoAllow").onclick = () => decide("allowed");
  byId("btnDemoDeny").onclick = () => decide("denied");
  byId("btnDemoReplay").onclick = () => {
    example = (example + 1) % scenarios.length;
    byId("demoTime").textContent = new Date().toTimeString().slice(0, 8);
    decide("held");
  };
  byId("demoTime").textContent = new Date().toTimeString().slice(0, 8);
  languages.forEach(btn => btn.onclick = () => translate(btn.dataset.lang));
  translate(initialLanguage());
  document.querySelector(".languages").hidden = false;
  byId("demo").hidden = false;

  const chooser = document.querySelector(".chooser");
  const choices = chooser.querySelectorAll("button");
  function select(selected) {
    choices.forEach(button => {
      button.setAttribute("aria-pressed", button === selected);
      byId(button.getAttribute("aria-controls")).hidden = button !== selected;
    });
  }
  choices.forEach(button => button.onclick = () => select(button));
  select(choices[0]);
  chooser.hidden = false;

  const dialog = document.querySelector("dialog");
  const viewport = dialog.querySelector(".viewport");
  const large = viewport.querySelector("img");
  function zoom(full) {
    viewport.classList.toggle("full", full);
    byId("zoom").textContent = full ? (polish ? "Dopasuj" : "Fit") : (polish ? pl.zoom : "Actual size");
    viewport.scrollTo(0, 0);
  }
  document.querySelectorAll(".preview").forEach(link => {
    link.onclick = event => {
      if (!dialog.showModal || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
      event.preventDefault();
      large.src = link.href;
      large.alt = link.querySelector("img").alt;
      byId("preview-title").textContent = large.alt;
      dialog.showModal();
      zoom(false);
    };
  });
  byId("zoom").onclick = () => zoom(!viewport.classList.contains("full"));
  byId("close").onclick = () => dialog.close();
  dialog.onkeydown = event => {
    if (event.key === "Escape") {
      event.preventDefault();
      dialog.close();
    }
  };
  dialog.onclick = event => {
    if (event.target === dialog) dialog.close();
  };
})();
