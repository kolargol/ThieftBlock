# ThieftBlockVerifier (`tb-verify`)

Osobne narzędzie CLI do aktywnej weryfikacji QA mechanizmów detekcji i wstrzymywania procesów w **ThieftBlock** (`EVFILT_PROC`, `CommandPayloadAnalyzer`, `VNode/libproc`, dowiązania symboliczne, plik-pułapka Canary oraz audyt transferu `COPY`).

Ze względów bezpieczeństwa `tb-verify` działa **wyłącznie na syntetycznych katalogach testowych** (`--init-fixture`) i odmawia wskazania prawdziwych magazynów poświadczeń użytkownika, przeglądarek, Pęku kluczy oraz głównych katalogów systemowych/domowych. Wstrzymane procesy potomne (`SSTOP`) są po zaobserwowaniu automatycznie czyszczone (`SIGKILL`), aby nie pozostawiać zamrożonych procesów w kolejce alertów.

## Budowanie

```bash
swiftc -O Tools/ThieftBlockVerifier/Sources/tb-verify/main.swift -o /tmp/tb-verify
```

lub przez Swift Package Manager:

```bash
swift build -c release --package-path Tools/ThieftBlockVerifier
```

## Użycie

1. **Lista dostępnych testów i kategorii:**
   ```bash
   /tmp/tb-verify --list
   ```

2. **Utworzenie syntetycznego sejfu testowego:**
   ```bash
   /tmp/tb-verify --init-fixture ~/Work/tb-qa-fixture
   ```
   Dodaj utworzony katalog w **ThieftBlock → Sejfy → Dodaj sejf** (tryb *Uzbrojony*, pole dozwolonych programów właściciela pozostaw puste) lub jako **Obszar roboczy agenta AI**.

3. **Uruchomienie wybranych testów lub kategorii:**
   ```bash
   # Pojedyncze lub wybrane scenariusze (po przecinku lub wielokrotne --test)
   /tmp/tb-verify --vault-dir ~/Work/tb-qa-fixture --test direct-cli-read,symlink-alias-read

   # Cała kategoria (exec, symlink, script, vnode, false-positive, copy, canary)
   /tmp/tb-verify --vault-dir ~/Work/tb-qa-fixture --category script

   # Wszystkie standardowe testy (tryb Uzbrojony domyślnie oczekuje SSTOP = hold)
   /tmp/tb-verify --vault-dir ~/Work/tb-qa-fixture --all

   # Weryfikacja w trybie Tylko nadzór (Watch Only) lub Ścisłym (Strict)
   /tmp/tb-verify --vault-dir ~/Work/tb-qa-fixture --all --expect observe
   /tmp/tb-verify --vault-dir ~/Work/tb-qa-fixture --all --expect stop

   # Weryfikacja audytu transferu COPY do katalogu docelowego
   /tmp/tb-verify --vault-dir ~/Work/tb-qa-fixture --dest-dir /Volumes/TestUSB/qa --test copy-destination-transfer
   ```
