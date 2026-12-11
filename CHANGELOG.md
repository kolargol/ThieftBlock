# Changelog

All notable changes to **ThieftBlock** will be documented in this file.

## [1.0.0] - 2026-12-11

### Added
- **Tray-Only macOS Application (`LSUIElement`)**: Sleek dark-glass menu bar popover, 4-tab Control Center window, always-on-top critical floating alert panel, and custom macOS squircle `AppIcon`.
- **Browser & Password Vault Protection**: Owner-locked rules with `Security.framework` Team ID & signature verification for Safari (including Safari Cryptex & `AuthenticationServicesAgent`), Firefox, Google Chrome, 1Password, Proton Pass, and macOS Keychain.
- **Shell & Cloud Credential Protection**: Real-time monitoring and POSIX `0700`/`0600` + BSD `UF_IMMUTABLE` (`chflags uchg`) hardening for `~/.ssh`, `~/.aws`, `~/.azure`, `~/.kube`, `~/.config/gcloud`, `~/.gnupg`, registry tokens, and custom secret paths.
- **Multi-Layer macOS Interception Engine**:
  - Apple `EndpointSecurity.framework` (`ES_EVENT_TYPE_AUTH_OPEN`) kernel pre-open integration.
  - Rising-edge Darwin `kqueue` (`EVFILT_VNODE`) + `libproc` (`PROC_PIDFDVNODEPATHINFO` & `KERN_PROCARGS2`) file-descriptor and CLI threat attribution.
  - Real-time `SIGSTOP` process hold with interactive `ALLOW` (`SIGCONT` + scoped timed/permanent trust rules) and `DENY & KILL` (`SIGKILL`).
- **Infostealer Defenses**: Keychain CLI dump detection (`security find-generic-password` / `dump-keychain`), AppleScript `hidden answer` phishing prompt detection, `DYLD_*` / `ELECTRON_RUN_AS_NODE` / `--remote-debugging-port` injection checks, supply-chain package manager attribution, Canary Honeypot tripwires, and LaunchAgents persistence monitoring.
- **Autostart & Quit Confirmation**: Aqua `LaunchAgent` login autostart toggle (`~/Library/LaunchAgents/pro.thieftblock.macos.plist`) and quit confirmation dialog.
- **Distribution & CI**: Universal (`arm64` + `x86_64`) Developer ID code-signing, DMG/ZIP packaging, and notarization script (`scripts/sign-and-package.sh`) + GitHub Actions CI workflow.
