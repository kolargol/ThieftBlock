<p align="center">
  <img src="docs/assets/app-icon.png" alt="ThieftBlock Icon" width="128" height="128">
</p>

<h1 align="center">ThieftBlock</h1>

<p align="center">
  <strong>Native macOS menu-bar secrets &amp; credential vault guard against infostealers, rogue scripts, and supply-chain attacks.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/platform-macOS%2014%2B%20(Universal)-0A84FF?style=flat-square" alt="macOS 14+ Universal">
  <img src="https://img.shields.io/badge/swift-6.0-FF7139?style=flat-square" alt="Swift 6">
  <img src="https://img.shields.io/badge/mode-Menu%20Bar%20Tray%20Only-30D158?style=flat-square" alt="Menu Bar Tray Only">
  <img src="https://img.shields.io/badge/license-MIT-blue?style=flat-square" alt="MIT License">
</p>

---

**ThieftBlock** locks your browser logins, password manager vaults, macOS Keychain, and developer shell credentials (`~/.ssh`, `~/.aws`, `~/.s3cfg`, `~/.azure`, `~/.kube`, `~/.gnupg`, registry tokens) to the verified applications and CLI tools that actually own them. Any unauthorized process reaching for a protected secret is frozen in place (`SIGSTOP`), logged in a live forensic **Access Log** (with collapsible folder grouping and automatic 3-day / `N`-event retention), and held for your explicit **ALLOW** or **DENY & KILL** decision.

## Interface Preview

### Control Center & Vault Management
<p align="center">
  <img src="img/activity-log.jpg" alt="ThieftBlock Control Center — Protected Vaults & Access Log" width="880">
</p>
<p align="center">
  <em>Dark-glass macOS Control Center with quick switching across <strong>Access Log</strong>, <strong>Protected Vaults</strong>, <strong>Identity &amp; Hardening</strong>, and <strong>Rules &amp; Engine</strong>—showing live detection status, verified Apple Team / Bundle IDs, custom secret rules, and per-vault enforcement modes.</em>
</p>

### Real-Time Critical Alert Popup (`SIGSTOP` Hold)
<p align="center">
  <img src="img/popup.jpg" alt="ThieftBlock Critical Held Alert Popup" width="460">
</p>
<p align="center">
  <em>Always-on-top floating notification triggered the instant an unauthorized process reaches for a protected secret or canary tripwire. Displays full process ancestry, PID, touched vault, threat class, and code-signing status while holding the process frozen for your <strong>ALLOW</strong> (Once / 5m / 1h / Always), <strong>DENY</strong> (Kill / Permanent Block), or <strong>DETAILS</strong> decision.</em>
</p>

## Key Features

- **Tray-Only macOS Experience (`LSUIElement`)**: Lives strictly in the macOS menu bar with zero Dock clutter—includes a fast Tray Popover, a 4-tab **Control Center** (`Access Log`, `Protected Vaults`, `Identity & Hardening`, `Rules & Engine`) that opens centered in your active macOS Space, an always-on-top **Critical Alert Card**, automatic **English & Polish** localization (follows macOS language by default with live switching), configurable **Activity Log retention** (max 3 days or 200–2000 events), quit confirmation, and one-click **Autostart at macOS Login**.
- **Focused Vault Coverage**:
  - **Browsers**: Safari (including Safari Cryptex & AutoFill services), Firefox, and Google Chrome (plus Keychain `"Chrome Safe Storage"` extraction protection).
  - **Password Managers, Notes, 2FA & Keychain**: 1Password, Proton Pass, macOS Keychain (`~/Library/Keychains`, `/Library/Keychains`), Apple Notes (`NoteStore.sqlite`), and macOS Messages & 2FA OTP Codes (`~/Library/Messages/chat.db`).
  - **Shell, Cloud, Registry & DB Credentials**: `~/.ssh`, `~/.aws`, `~/.s3cfg` (S3cmd), `~/.terraform.d/credentials.tfrc.json`, `~/.azure`, `~/.kube`, `~/.config/gcloud`, `~/.gnupg` (including `private-keys-v1.d`), `~/.npmrc`, `~/.pypirc`, `~/.netrc`, `~/.git-credentials`, `~/.docker/config.json`, `~/.config/gh/hosts.yml`, `~/.cargo/credentials.toml`, `~/.gem/credentials`, `~/.composer/auth.json`, `~/.pgpass`, `~/.my.cnf`, shell command histories (`~/.zsh_history`, `~/.bash_history`), and custom `.env` / secret paths.
- **Multi-Layer Low-CPU macOS Defense Engine (`~0.1%` Idle CPU)**:
  - **Apple `EndpointSecurity.framework` (`ES_EVENT_TYPE_AUTH_OPEN`)**: Kernel pre-open hook ready when signed with Apple's managed ES entitlement.
  - **XNU `kevent64(EVFILT_PROC, NOTE_FORK | NOTE_EXEC)` Shell & Script Interceptor**: Pre-emptively freezes (`<20 µs` `SIGSTOP`) unauthorized CLI readers (`cat ~/.ssh/id_ed25519`, `s3cmd ls`, `curl -F @~/.aws/credentials`), inline `-c`/`-e` interpreter payloads (`bash -c`, `python3 -c`, `node -e`), user script bodies (`./steal.sh`, `python3 exfil.py`), and symlink alias bypasses before a single byte is leaked.
  - **APFS Nanosecond `st_atimespec` Sentinel**: Detects zero-fork in-shell builtin redirections (`read < ~/.ssh/id_rsa`) and string-obfuscated `<1ms` binaries reading discrete secret files (including nested subdirectories like `~/.gnupg/private-keys-v1.d`).
  - **Syscall-Delta `libproc` (`PROC_PIDTASKALLINFO` + `PROC_PIDFDVNODEPATHINFO`) & `EVFILT_VNODE`**: Real-time open file-descriptor attribution with C-memory prefix filtering, SQLite/LevelDB deduplication, and full `KERN_PROCARGS2` ancestry inspection (`Terminal › zsh › npm › node`).
  - **POSIX `SIGSTOP` Hold Gate**: Freezes unauthorized user processes immediately until you click **ALLOW** (Once / 5m / 1h / Always → `SIGCONT`) or **DENY & KILL** (`SIGKILL`), with one-click pasteable forensic reports.
- **Heuristic Data-Leak, Obfuscation & Anti-Hijack Hardening**:
  - **Obfuscation & Exfiltration Heuristics (`ExfiltrationHeuristicEngine`)**: De-obfuscates embedded Base64 payloads in memory before execution, blocks ClickFix/AMOS decode-to-shell loaders (`base64 -d | sh`, `exec(b64decode(...))`), intercepts automated credential-discovery crawls via macOS Spotlight (`mdfind`), `find`, and recursive `grep`/`rg`, and flags active network exfiltration sinks (`curl`, `nc`, Discord/Telegram/webhook drop endpoints).
  - **Living-off-the-Land CLI Exporters & Vault Memory Protection**: Intercepts `security find-generic-password` / `dump-keychain` / `find-key` / `export`, GnuPG `gpg --export-secret*` private key exports, 1Password CLI (`op read` / `--reveal`), direct `git credential fill` / unparented `git-credential-osxkeychain get` token dumps, `osascript` `with hidden answer` fake password dialogs, supply-chain `ssh-add` / `pbpaste` scraping, and `lldb`/`gcore`/`frida` debugger attaches against running vault apps.
  - **Cryptographic Identity & Runtime Env-Hijack Checks**: Validates Apple `Security.framework` signatures, Bundle IDs, and vendor Team IDs (`EQHXZ8M8AV`, `43AQ936H96`, `2BUA8C4S2C`, `2SB5Z68H26`) and detects weaponized environment hooks (`DYLD_INSERT_LIBRARIES`, `ELECTRON_RUN_AS_NODE` on Electron bundles, `SSLKEYLOGFILE`, and untrusted `/tmp` or `~/Downloads` hooks in `PYTHONPATH`, `NODE_OPTIONS --require`, `GIT_ASKPASS`, `SSH_ASKPASS`).
  - **Canary Honeypot Tripwires**: Deploys decoy credentials (`~/.thieftblock-canary/aws_recovery_keys.ini`) with zero legitimate owners so directory-sweeping stealers trigger an instant `SIGSTOP` freeze.
  - **Credential, SSH & Git Hook Hardening**: Enforces `0700`/`0600` POSIX permissions, optional BSD **`UF_IMMUTABLE` (`chflags uchg`)** file locks, hardlink alias (`st_nlink > 1`) checks, `~/.ssh/config` (`ProxyCommand`/`ForwardAgent`), `~/.ssh/authorized_keys` (`command=`), and `~/.gitconfig` (`credential.helper`/`hooksPath`/`fsmonitor`) audits, plus **`LaunchAgents` & shell/Git persistence monitoring**.

## Installation & Permissions

1. Download `ThieftBlock-<VERSION>-macOS.dmg` from **Releases** (or build locally below) and drag **ThieftBlock.app** to `/Applications`.
2. Launch **ThieftBlock.app**—its shield icon appears in the top-right macOS Menu Bar.
3. *(Recommended)* Grant **Full Disk Access** in **System Settings → Privacy & Security → Full Disk Access** so ThieftBlock can monitor TCC-protected vaults such as `~/Library/Safari`, `~/Library/Messages`, and `Apple Notes`.

## Building & Testing from Source

```bash
# Open in Xcode
open ThieftBlock.xcodeproj

# Run the full unit & live SIGSTOP interception test suite (59 tests)
xcodebuild -project ThieftBlock.xcodeproj -scheme ThieftBlock -destination 'platform=macOS' test
```

## Code Signing, DMG Packaging & Notarization

The repository includes [`scripts/sign-and-package.sh`](scripts/sign-and-package.sh), configured to build a Universal (`arm64` + `x86_64`) Release binary with **Hardened Runtime**, sign with **Developer ID Application** (`Zbigniew Zolkiewski`, Team `74K56878JF`), and output `.dmg`, `.zip`, and `SHA256SUMS.txt` into `dist/`:

```bash
# Build Universal Release, sign with Developer ID Application, and package DMG + ZIP + SHA256SUMS
./scripts/sign-and-package.sh

# Sign and submit to Apple Notary Service + staple ticket
./scripts/sign-and-package.sh --notarize --keychain-profile "THIEFTBLOCK_NOTARY"

# Sign with Apple Development certificate (local testing)
./scripts/sign-and-package.sh --development

# Ad-hoc unsigned package (for CI or machines without Apple Developer certificates)
./scripts/sign-and-package.sh --adhoc
```

### Setting Up an Apple Notary Keychain Profile (`notarytool`)

Before running `--notarize --keychain-profile "THIEFTBLOCK_NOTARY"` for the first time, create a stored credential profile in your macOS Keychain:

1. **Generate an App-Specific Password**:
   - Sign in to [https://account.apple.com](https://account.apple.com).
   - Navigate to **Sign-In and Security → App-Specific Passwords**.
   - Click **Generate an app-specific password**, name it (e.g. `ThieftBlock Notary`), and copy the `xxxx-xxxx-xxxx-xxxx` password. *(Regular Apple ID passwords are not accepted by `notarytool`.)*

2. **Store the Profile in Keychain**:
   ```bash
   xcrun notarytool store-credentials "THIEFTBLOCK_NOTARY" \
     --apple-id "your-apple-id@email.com" \
     --team-id "74K56878JF"
   ```
   Paste the `xxxx-xxxx-xxxx-xxxx` App-Specific Password when prompted. `notarytool` validates it with Apple and stores `"THIEFTBLOCK_NOTARY"` in your login Keychain.

   *(Alternative using an App Store Connect API `.p8` key instead of an Apple ID password:)*
   ```bash
   xcrun notarytool store-credentials "THIEFTBLOCK_NOTARY" \
     --key /path/to/AuthKey_XXXXXXXXXX.p8 \
     --key-id "XXXXXXXXXX" \
     --issuer "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
   ```

3. **Build, Sign, Notarize & Staple**:
   ```bash
   ./scripts/sign-and-package.sh --notarize --keychain-profile "THIEFTBLOCK_NOTARY"
   ```
   This signs the Universal `.app` and `.dmg`, submits the `.dmg` to Apple's Notary Service, waits for approval, and staples the ticket onto both `dist/ThieftBlock-<VERSION>-macOS.dmg` and `dist/ThieftBlock.app`.

### Versioning & CI/CD Integration

`Info.plist` expands `$(MARKETING_VERSION)` and `$(CURRENT_PROJECT_VERSION)` directly from Xcode build settings, managed via `./scripts/bump-version.sh`:

```bash
./scripts/bump-version.sh --show                 # Show current version & build (e.g. 1.0.0 (build 1))
./scripts/bump-version.sh patch                  # 1.0.0 -> 1.0.1 (and increments build number)
./scripts/bump-version.sh minor                  # 1.0.0 -> 1.1.0 (and increments build number)
./scripts/bump-version.sh major                  # 1.0.0 -> 2.0.0 (and increments build number)
./scripts/bump-version.sh 1.2.0 --build 42       # Set explicit version and build number
./scripts/bump-version.sh patch --commit --tag   # Bump, commit, and create annotated vX.Y.Z git tag
```

For ephemeral CI/CD builds (without modifying tracked files), pass `--version` / `--build-number` (or `APP_VERSION` / `BUILD_NUMBER` env vars) to `sign-and-package.sh`:

```bash
./scripts/sign-and-package.sh --version 1.1.0 --build-number 104 --notarize --keychain-profile "THIEFTBLOCK_NOTARY"
```

In GitHub Actions (`.github/workflows/macos-ci.yml`), builds run exclusively when pushing a semantic version tag (`vX.Y.Z`, e.g. `git push origin v1.1.0`), automatically stamping the tag's version + `github.run_number` and publishing a GitHub Release with `.dmg`, `.zip`, `thieftblock-latest.json`, and `SHA256SUMS.txt`.

### Automatic Updates (`https://saturn.onefellow.com/d/thieftblock-latest.json`)

`./scripts/sign-and-package.sh` automatically generates `dist/thieftblock-latest.json` alongside `dist/ThieftBlock-<VERSION>-macOS.dmg` (computed **after** notarization & stapling so the SHA-256 and byte size match the final stapled `.dmg`):

```bash
# Publish a new release:
./scripts/bump-version.sh patch
./scripts/sign-and-package.sh --notarize --keychain-profile "THIEFTBLOCK_NOTARY" --release-notes "Security & monitoring improvements."
# Upload both dist/ThieftBlock-<VERSION>-macOS.dmg and dist/thieftblock-latest.json to https://saturn.onefellow.com/d/
```

ThieftBlock checks `https://saturn.onefellow.com/d/thieftblock-latest.json` periodically (every 6 hours, or on demand via **Rules & Engine → Check Now** / menu bar **Check for Updates…**) and enforces 6 security gates before applying an update:
1. **Pinned HTTPS Origin & Redirect Blocking**: Rejects plaintext HTTP and blocks HTTP redirects outside `saturn.onefellow.com`.
2. **Strict Anti-Downgrade Gate**: Only installs versions strictly newer than the running semantic version / build number and compatible with the host macOS version.
3. **Owner-Only `0700` Staging**: Stages inside `~/Library/Application Support/ThieftBlock/Updates/` (`0700`, verified via `lstat` against symlinks/group/world writes — never `/tmp`).
4. **Pre-Mount SHA-256 & Size Verification**: Verifies exact `CryptoKit.SHA256` and `sizeBytes` on the downloaded `.dmg` before mounting read-only (`-readonly -nobrowse -noautoopen`) and copying `ThieftBlock.app` into private `0700` storage.
5. **Cryptographic Apple Developer ID Pinning (`SecRequirement`)**: Enforces `anchor apple generic`, bundle ID `pro.thieftblock.macos`, Apple Developer ID Application OIDs, and Team ID **`74K56878JF`** (`kSecCSCheckAllArchitectures | kSecCSCheckNestedCode | kSecCSStrictValidate`), plus `Info.plist` anti-replay version matching.
6. **Pending-Alert Safety & Atomic Rollback Swap**: Defers automatic restart while any suspicious process is held awaiting user review, then swaps atomically with automatic backup rollback.

## Project Layout

```text
ThieftBlock/
├── App/               # LSUIElement tray lifecycle, MenuBarController, FloatingAlertPanelController
├── Assets.xcassets/   # macOS squircle AppIcon.appiconset (16pt–512pt @1x/@2x)
├── Models/            # ProtectedVault, ProcessInfoRecord, AccessEvent, TrustRule, AppIdentityReport, Localization
├── Security/          # PolicyEngine, ExfiltrationHeuristicEngine, CommandPayloadAnalyzer, FileAccessMonitor,
│                      # ProcessLifecycleMonitor, EndpointSecurityBridge, ProcessInterceptor, AutoUpdateManager
└── Views/             # SwiftUI dark-glass TrayPopoverView, ControlCenterView, LiveAccessLogView, etc.
ThieftBlockTests/      # XCTest suite covering policy, heuristics, SSH_AUTH_SOCK, SIGSTOP preemption & auto-update
scripts/               # Developer ID code-signing, DMG/ZIP packaging, notarization, and bump-version.sh
```

## License

Released under the [MIT License](LICENSE). Copyright © 2026 Zbigniew Zolkiewski.
