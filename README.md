<p align="center">
  <img src="docs/assets/app-icon.png" alt="ThieftBlock Icon" width="128" height="128">
</p>

<h1 align="center">ThieftBlock</h1>

<p align="center">
  <strong>macOS menu-bar monitor for browser vaults, password managers, Keychain, and shell credentials.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-1.3.0-0A84FF?style=flat-square" alt="Version 1.3.0">
  <img src="https://img.shields.io/badge/platform-macOS%2014%2B%20(Universal)-0A84FF?style=flat-square" alt="macOS 14+ Universal">
  <img src="https://img.shields.io/badge/swift-6.0-FF7139?style=flat-square" alt="Swift 6">
  <img src="https://img.shields.io/badge/mode-Menu%20Bar%20Only-30D158?style=flat-square" alt="Menu Bar Only">
  <img src="https://img.shields.io/badge/license-MIT-blue?style=flat-square" alt="MIT License">
</p>

---

**ThieftBlock** watches for processes accessing protected credentials and checks them against vault owners and your trust rules. In **Armed** mode it attempts to suspend unauthorized processes with `SIGSTOP`. For a held process, choose **Allow** (`SIGCONT`) or **Deny & Kill** (`SIGKILL`) in the alert or **Activity**.

**Protection is best effort.** The shipped app runs in user space. A process can read data before suspension or between scans. Full Disk Access improves visibility but does not enable kernel authorization. A privileged EndpointSecurity extension is [planned, not shipped](SECURITY.md#planned-endpointsecurity-system-extension).

**Custom vaults:** Browse for a file or folder (including hidden files), or type a path. Leave owners empty to reject even globally trusted apps and system services unless explicitly approved for that vault. Armed holds and Strict stops confirmed readers where safe; Watch only logs. Short GUI reads can escape detection. A changed access time alone is logged as an unknown reader, never proof of a block. Adding a vault does not change permissions.

**Credential file permissions** shows only the configured custom vault paths, not their contents. Use **Re-Scan System** to refresh modes and immutable flags. After confirmation, **Harden Permissions** also covers all nested files and folders, including hidden items not listed (0700 for directories, 0600 for files, preserving owner execute). Immutable locks apply individually and do not prevent reads. Symlinks and hard-linked files are not modified.

- **Download (signed Universal DMG):** https://saturn.onefellow.com/d/ThieftBlock-1.3.0-macOS.dmg
- **Source repository:** https://github.com/kolargol/ThieftBlock

## Interface

Click the menu-bar shield to review pending decisions and recent activity. Click the mode badge to switch global protection: **Armed** (green), **Strict** (red), **Watch Only** (blue) or **Off** (gray). Turning protection off resumes held processes. Choose **Open** for the main window, or right-click the shield to jump directly to a section. The interface follows the macOS appearance and accent color.

| Sidebar | Actions |
| --- | --- |
| **Activity** | Search, filter, inspect and export events. Select a pending decision to resolve it in the inspector or reopen its alert. |
| **Vaults** | Review protected paths, set per-vault modes and add custom vaults. |
| **Protection** | Change the global mode, run Self-Test, check monitoring status and manage credential protection. |
| **Rules** | Inspect or remove trust and deny rules. |
| **Settings** | Configure language, log retention, Launch at Login, quit confirmation and updates. |

Closing a floating alert does not resume or terminate a held process. Use **Pending decisions** in the menu-bar popover or **Activity** to select the process by PID, then allow or deny it. Clearing activity keeps unresolved holds.

**Recent activity** shows up to five distinct groups in the popover. Each row shows the latest occurrence and opens that event in **Activity**. Different outcomes stay separate.

**Open at first scan** means a file was open when monitoring started or the watched paths were refreshed. It does not establish when the file was opened or whether its contents were read. Routine owner observations from that scan remain in Activity but are omitted from Recent activity. Alerts are still evaluated normally. Activity groups SQLite companion files in the folder preview and shows friendly names for recognized, verified Apple services. Expand a group or inspect an event for the recorded paths and process details.

### Critical Alert Popup (`SIGSTOP` Hold)
<p align="center">
  <img src="img/popup.jpg" alt="ThieftBlock Critical Held Alert Popup" width="460">
</p>
<p align="center">
  <em>Floating alert displayed when an unauthorized process is suspended. Shows process ancestry, PID, target path, threat category, and code-signing status, with controls for <strong>ALLOW</strong> (Once / 5m / 1h / Always), <strong>DENY</strong> (Kill / Permanent Block), and <strong>DETAILS</strong>.</em>
</p>

For recognized shells and interpreters, **Always Trust** is unavailable because it would cover every script run by that executable. Prefer **Allow Once**. A timed approval can also cover other scripts during its lifetime. Existing permanent interpreter approvals are inactive and can be removed in **Rules**.

For direct password lookups with `/usr/bin/security`, Apple's signature identifies the tool, not the app requesting the lookup. **Allow Once** resumes the held request. **Allow for This Session** permits the same lookup until the requesting process exits, without a fixed time limit. Session and timed approvals apply only to the same parent process instance, vault and exact command arguments. Restarting the caller or ThieftBlock requires fresh approval. Without a verifiable parent, only the currently held request can be approved. Existing tool-wide approvals do not authorize these lookups.

When a Keychain alert opens, it shows repeated matching requests recorded in the last 60 seconds, including the current request. The count uses retained log entries, not successful password reads.

In **Vaults**, click **View alert** to open the most recent retained alert in **Activity**, including the requesting process, evidence and outcome.

## Capabilities

- **Menu-Bar Application (`LSUIElement = true`)**: Runs without a Dock icon. The main window opens in the active macOS Space and preserves its size. Supports English and Polish, quit confirmation, and optional launch at login.
- **Protected Vaults**:
  - **Browsers**: Safari (including Cryptex and AutoFill helpers), Firefox, Google Chrome, Brave Browser, Microsoft Edge, Arc, Opera and Vivaldi. Chromium profile roots cover multiple profiles, including their cookies and saved logins.
  - **Messaging sessions**: Telegram Desktop and Telegram Lite `tdata`, plus Discord's local LevelDB, session storage and local state.
  - **Desktop wallets**: Bitcoin Core wallet directories and legacy database files, Electrum's default wallet directory, and Exodus wallet data and backups. Wallet apps have **no automatic approval**. Review the app identity in Armed mode before enabling Strict mode, which can terminate even a legitimate wallet process. Add custom vaults for nonstandard data directories.
  - **Password Managers, Notes, Messages & Keychain**: 1Password, Proton Pass, macOS Keychain (`~/Library/Keychains`, `/Library/Keychains`), Apple Notes (`NoteStore.sqlite`), and macOS Messages (`~/Library/Messages/chat.db`).
  - **Shell, Cloud, Registry & Database Credentials**: `~/.ssh` and active `SSH_AUTH_SOCK` UNIX domain sockets (`ssh-agent`, `gpg-agent --enable-ssh`, 1Password, Secretive), `~/.aws`, `~/.s3cfg`, `~/.terraform.d/credentials.tfrc.json`, `~/.azure`, `~/.kube`, `~/.config/gcloud`, `~/.gnupg` (including `private-keys-v1.d`), `~/.npmrc`, `~/.pypirc`, `~/.netrc`, `~/.git-credentials`, `~/.docker/config.json`, `~/.config/gh/hosts.yml`, `~/.cargo/credentials.toml`, `~/.gem/credentials`, `~/.composer/auth.json`, `~/.pgpass`, `~/.my.cnf`, shell history files (`~/.zsh_history`, `~/.bash_history`), and user-defined custom paths (e.g. `.env`).
- **Detection & Enforcement Layers**:
  - **Process events (`EVFILT_PROC`)**: On fork and exec notifications, the monitor checks arguments, scripts and symlinks for protected paths. It can request an early hold for commands such as `cat ~/.ssh/id_ed25519`, but the kernel does not wait for that decision.
  - **Open descriptors (`libproc`)**: Periodic scans check open files and UNIX sockets, skipping idle processes. The scanner requests current-user PIDs from macOS, rechecks ownership and inspects up to the first 512 descriptors per process using a reusable buffer. VNode notifications (`EVFILT_VNODE`) trigger additional scans on changes such as writes or renames. They do **not** report reads.
  - **APFS access times**: A timestamp change on a tracked file may indicate a past read. It does not identify the reader, so this signal alone does not trigger suspension or termination.
  - **Monitoring status**: Protection shows process watcher activity, the last completed descriptor scan and counts of attached and unavailable VNode watchers. A running scanner or successful directory probe does not establish visibility into every vault.
  - **Alert outcomes**: The daily count includes alerts still in the log, not confirmed blocks. The log distinguishes command intent, observed descriptors and access-time hints. **Alert only** (`alertOnly` in JSON) means no process was suspended or stopped and no open was denied by ThieftBlock. A sent signal is not confirmation that the process stopped or that a read was prevented.
  - **Activity Log Retention**: Retains events for up to 3 days or a configurable cap (`200`–`2000` events, default `500`), evicting oldest resolved entries while preserving currently held processes. JSON exports, copied reports and copied command lines mask recognized password flags, private key blocks and common tokens. Review output before sharing: redaction is not exhaustive.
- **Heuristics & Local Hardening**:
  - **Command & Payload Analysis (`ExfiltrationHeuristicEngine`)**: Decodes Base64 payloads in command arguments, detects decode-to-shell chains (`base64 -d | sh`, `exec(b64decode(...))`), flags credential-discovery scans (`mdfind`, `find`, recursive `grep`/`rg`), and catches CLI secret exporters (`security dump-keychain` / `find-generic-password`, `gpg --export-secret*`, `op read` / `--reveal`, `git credential fill`, `osascript` `with hidden answer` prompts, `ssh-add` / `pbpaste` scraping, and `lldb`/`gcore`/`frida` debugger attaches).
  - **Code Signature & Environment Checks**: Validates live `Security.framework` code signatures, Apple platform provenance, vendor Team IDs (`EQHXZ8M8AV`, `43AQ936H96`, `2BUA8C4S2C`, `2SB5Z68H26`), and trusted CLI installation paths. Flags `DYLD_INSERT_LIBRARIES`, `ELECTRON_RUN_AS_NODE`, `SSLKEYLOGFILE`, and untrusted `/tmp` or `~/Downloads` hooks in `PYTHONPATH`, `NODE_OPTIONS`, `GIT_ASKPASS`, and `SSH_ASKPASS`.
  - **Canary Decoy, File Locks & Persistence Watch**: Optional decoy file (`~/.thieftblock-canary/aws_recovery_keys.ini`) with no automatic owners. Self-Test requires Armed or Strict and cleans up an unheld probe after five seconds. Canary setup refuses unrelated files; removal does not recursively delete the directory. Credential tools include `0700`/`0600` permission hardening, BSD `UF_IMMUTABLE` toggles and SSH/Git audits. Persistence scans compare LaunchAgents and shell profiles with a SHA-256 baseline, including missing and unreadable entries. Unreadable entries retain their previous hashes when changes are acknowledged.

## Installation & Permissions

1. Download `ThieftBlock-<VERSION>-macOS.dmg` (or build locally) and copy **ThieftBlock.app** to `/Applications`.
2. Launch **ThieftBlock.app** — the shield icon appears in the macOS menu bar.
3. *(Recommended)* Enable **Full Disk Access** in **System Settings → Privacy & Security → Full Disk Access** to allow monitoring TCC-protected directories (`~/Library/Safari`, `~/Library/Messages`, `Apple Notes`). ThieftBlock re-checks Full Disk Access automatically when returning from System Settings.
4. *(For in-place updates on macOS 13+)* If macOS prompts for **App Management** (`System Settings → Privacy & Security → App Management`), allow ThieftBlock to replace `/Applications/ThieftBlock.app`.

## Building & Testing from Source

```bash
# Open in Xcode
open ThieftBlock.xcodeproj

# Run the full XCTest suite. Use the executed-test summary for the current count.
xcodebuild -project ThieftBlock.xcodeproj -scheme ThieftBlock -destination 'platform=macOS' test
```

Policy tests check decisions for known inputs. Live tests also depend on macOS scheduling and caches. To measure timing variability, repeat a synthetic integration case with `-only-testing:ThieftBlockTests/ShellAndScriptAttackTests/testFirstColdRunCatSSHPrivateKeyEmitsZeroBytesBeforeSIGSTOPAndAllowOnceDoesNotLeakToNextCat -test-iterations 20`. Report all attempts, including misses, with the machine and OS version. A passing suite is not a theft-prevention rate. Measure detection, correct attribution, signal delivery, bytes read, latency (median/p95/p99), duplicate alerts, monitor errors and benign false positives separately.

> Note: The `Debug` Xcode configuration uses bundle ID `pro.thieftblock.macos.debug` so local ad-hoc builds and test runs do not overwrite `/Applications/ThieftBlock.app` (`pro.thieftblock.macos`) in LaunchServices or TCC.

## Code Signing, Packaging & Notarization

[`scripts/sign-and-package.sh`](scripts/sign-and-package.sh) builds a Universal (`arm64` + `x86_64`) Release binary with Hardened Runtime, signs with `Developer ID Application` (`Zbigniew Zolkiewski`, Team `74K56878JF`) using an explicitly pinned canonical Designated Requirement (preserving TCC Full Disk Access across updates), generates `dist/thieftblock-latest.json` and `dist/SHA256SUMS.txt`, and updates download links in `docs/`:

```bash
# Build Universal Release, sign with Developer ID Application, and package DMG + ZIP + manifest
./scripts/sign-and-package.sh

# Sign, submit to Apple Notary Service, staple ticket, and generate manifest
./scripts/sign-and-package.sh --notarize --keychain-profile "THIEFTBLOCK_NOTARY"

# Skip updating docs/ download links during local test packaging
./scripts/sign-and-package.sh --no-site-update

# Sign with Apple Development certificate (local testing)
./scripts/sign-and-package.sh --development

# Ad-hoc package (CI or machines without Apple Developer certificates)
./scripts/sign-and-package.sh --adhoc
```

### Configuring an Apple Notary Keychain Profile (`notarytool`)

1. Generate an App-Specific Password at [https://account.apple.com](https://account.apple.com) under **Sign-In and Security → App-Specific Passwords**.
2. Store credentials in Keychain:
   ```bash
   xcrun notarytool store-credentials "THIEFTBLOCK_NOTARY" \
     --apple-id "your-apple-id@email.com" \
     --team-id "74K56878JF"
   ```
   Or with an App Store Connect API `.p8` key:
   ```bash
   xcrun notarytool store-credentials "THIEFTBLOCK_NOTARY" \
     --key /path/to/AuthKey_XXXXXXXXXX.p8 \
     --key-id "XXXXXXXXXX" \
     --issuer "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
   ```
3. Build, sign, notarize, and staple:
   ```bash
   ./scripts/sign-and-package.sh --notarize --keychain-profile "THIEFTBLOCK_NOTARY"
   ```

### Versioning & CI/CD

`Info.plist` reads `$(MARKETING_VERSION)` and `$(CURRENT_PROJECT_VERSION)` from Xcode settings, managed with [`scripts/bump-version.sh`](scripts/bump-version.sh). Version bumps also synchronize the website's DMG links and English and Polish labels in `docs/`. Both `--commit` and `--tag` include these files. Set `UPDATE_BASE_URL` to override the existing download location.

```bash
./scripts/bump-version.sh --show                 # Show current version and build
./scripts/bump-version.sh patch                  # Increment patch and build number
./scripts/bump-version.sh minor                  # Increment minor and build number
./scripts/bump-version.sh major                  # Increment major and build number
./scripts/bump-version.sh 1.3.0 --build 20       # Set explicit version and build
./scripts/bump-version.sh patch --commit --tag   # Bump, commit, and create annotated vX.Y.Z tag
```

For ephemeral builds without modifying tracked files:
```bash
./scripts/sign-and-package.sh --version 1.3.0 --build-number 20 --notarize --keychain-profile "THIEFTBLOCK_NOTARY"
```

GitHub Actions (`.github/workflows/macos-ci.yml`) runs on semantic version tags (`vX.Y.Z`), runs the test suite, builds an ad-hoc verification package, and publishes release assets.

### Signed Updates (`https://saturn.onefellow.com/d/thieftblock-latest.json`)

ThieftBlock checks `https://saturn.onefellow.com/d/thieftblock-latest.json` every 6 hours (or manually via **Settings → Check Now**):

1. **Pinned HTTPS Origin**: Rejects HTTP and cancels redirects outside `saturn.onefellow.com`.
2. **Anti-Downgrade & OS Check**: Accepts only versions strictly newer than the running version/build and compatible with the host macOS version.
3. **Owner-Only `0700` Staging**: Stages downloads under `~/Library/Application Support/ThieftBlock/Updates/` verified via `lstat` (non-symlink, owned by current UID, mode `0700`).
4. **Pre-Mount Integrity Check**: Verifies exact `SHA-256` and `sizeBytes` before mounting the `.dmg` read-only (`-readonly -nobrowse -noautoopen`) and copying `ThieftBlock.app` into `0700` storage.
5. **Developer ID Signature Pinning**: Verifies `SecStaticCodeCheckValidityWithErrors` (`kSecCSCheckAllArchitectures | kSecCSCheckNestedCode | kSecCSStrictValidate`) against `anchor apple generic`, bundle ID `pro.thieftblock.macos`, Developer ID Application OIDs, Team ID `74K56878JF`, and `Info.plist` version matching.
6. **User-Confirmed In-Place Swap & Relaunch**: Pausing protection leaves scheduled update checks enabled. Verified updates wait at **Ready to Install**. After **Install & Restart**, ThieftBlock uses an atomic filesystem exchange for an existing installation and keeps the prior bundle until macOS accepts the launch request. On launch failure it attempts to swap back, reporting the recovery path if rollback fails. This is not a health check of the launched app.

## Project Layout

```text
ThieftBlock/
├── App/               # LSUIElement lifecycle, MenuBarController, FloatingAlertPanelController
├── Assets.xcassets/   # AppIcon.appiconset (16pt–512pt @1x/@2x)
├── Models/            # ProtectedVault, ProcessInfoRecord, AccessEvent, TrustRule, AppIdentityReport, Localization
├── Security/          # PolicyEngine, ExfiltrationHeuristicEngine, CommandPayloadAnalyzer, FileAccessMonitor,
│                      # ProcessLifecycleMonitor, EndpointSecurityBridge, ProcessInterceptor, AutoUpdateManager
└── Views/             # SwiftUI TrayPopoverView, ControlCenterView, LiveAccessLogView, VaultsView,
                       # HardeningAndIdentityView, RulesAndSettingsView, CriticalAlertCardView
ThieftBlockTests/      # XCTest policy, integration and live SIGSTOP interception tests
scripts/               # sign-and-package.sh (Developer ID signing, notarization, manifest, site sync), bump-version.sh
docs/                  # Static bilingual (EN/PL) single-page website (index.html, styles.css, app.js, assets/)
docs/                  # Security review notes and icon assets
```

## License

Released under the [MIT License](LICENSE). Copyright © 2026 Zbigniew Zolkiewski.
