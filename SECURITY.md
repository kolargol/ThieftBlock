# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.3.x   | Yes       |
| < 1.3.0 | No        |

## Threat Model & Scope

ThieftBlock is a local file-, socket-, and process-level credential monitor and access gate for macOS.

### What ThieftBlock Defends Against
- **User-space credential harvesters and rogue scripts**: Detects and suspends (`SIGSTOP`) unauthorized binaries, scripts, package-manager hooks (`npm`/`pip`/`brew`/`cargo`), and CLI agents attempting to read browser stores (Safari, Chrome, Firefox), password manager vaults (1Password, Proton Pass), macOS Keychain, Apple Notes, Messages (`chat.db`), or shell/cloud credentials (`~/.ssh`, `SSH_AUTH_SOCK`, `~/.aws`, `~/.s3cfg`, `~/.azure`, `~/.kube`, `~/.gnupg`, `~/.npmrc`, `~/.netrc`, `~/.git-credentials`, custom paths).
- **Short-lived CLI reads & obfuscated payloads**: Uses XNU `EVFILT_PROC` (`NOTE_FORK | NOTE_EXEC`) pre-exec freezing, APFS `st_atimespec` tracking, script-body inspection, symlink/hardlink checks, and Base64 payload decoding to catch commands such as `cat ~/.ssh/id_ed25519`, `security dump-keychain`, `security find-generic-password`, `gpg --export-secret*`, `op read`, `git credential fill`, and `osascript` hidden-answer password prompts.
- **Process impersonation & runtime injection**: Verifies live `Security.framework` code signatures (`SecCodeCopyGuestWithAttributes`), Apple platform binary provenance, vendor Team IDs, and trusted CLI installation directories. Flags `DYLD_INSERT_LIBRARIES`, `ELECTRON_RUN_AS_NODE`, `--remote-debugging-port`, `SSLKEYLOGFILE`, untrusted `PYTHONPATH`/`NODE_OPTIONS`/`GIT_ASKPASS`/`SSH_ASKPASS` hooks, and debugger attaches (`lldb`, `gcore`, `frida`).
- **Update supply-chain tampering**: Enforces HTTPS host pinning (`saturn.onefellow.com`), redirect blocking, strict semantic-version/build anti-downgrade checks, `0700` `lstat`-verified staging, pre-mount SHA-256 and byte-size checks, strict `SecRequirement` Developer ID Team `74K56878JF` verification (`kSecCSCheckAllArchitectures | kSecCSCheckNestedCode | kSecCSStrictValidate`), `Info.plist` anti-replay matching, and explicit user confirmation before installation.

### Security Invariants & Implementation Controls

- Vault matching recognizes `/System/Volumes/Data/` firmlink paths and local Time Machine mounts under `/Volumes/com.apple.TimeMachine.localsnapshots/` (standard `Backups.backupdb` layouts or `Data` / `… - Data` volume names). The CLI guard also checks `mount_apfs -s` and `tmutil restore` from local snapshots as possible access to historical credentials. These checks do not identify arbitrary mounts, external backup layouts or copies by file identity.

- While a decision is pending, a watchdog checks held processes about every 250 ms. If the original process is running or sleeping again, it rechecks birth time and executable safety before sending `SIGKILL` and alerting. This cannot prevent activity between checks or protect a stopped or killed monitor.
- `~/Library/Application Support/ThieftBlock/Config/` is a vault separate from update staging. On first use, the app trusts an existing legacy `config.json` in the parent directory once, migrates it, and stores a random HMAC-SHA256 key in the login Keychain. Subsequent launches verify the signed payload before applying any settings. Missing or invalid signed settings or an inaccessible key leave armed defaults and no user rules, with a Control Center warning and saving disabled. Restore the matching signed file and Keychain item, then restart. Integrity protection does not prevent rollback to an older authenticated file or an attack with access to the key.
- **Trust rule pinning**: User allow/deny rules bind executable path, bundle ID, and Team ID; `Allow Once` is restricted to the specific held PID or a single-use 30-second window.
- **EndpointSecurity fail-closed policy**: When running with Apple's `EndpointSecurity` entitlement, protected opens from unidentified or already-exited actors are denied in `Armed` and `Strict` modes.
- **Signal safety**: Critical system PIDs (`PID <= 1`, `launchd`, `WindowServer`, `tccd`, `securityd`, `loginwindow`, etc.) are never signaled, and signal delivery outcomes are checked.
- **Symlink-safe hardening**: Permission hardening (`0700`/`0600`) and BSD `UF_IMMUTABLE` (`chflags uchg`) operations open paths with `O_SYMLINK` and operate via `fstat`/`fchmod`/`fchflags` to avoid symlink-following attacks.
- **Log export redaction**: `exportAccessLogJSON()` redacts inline password flags, private key blocks, and common API token formats (`AKIA...`, `ghp_...`, `sk-...`, `xox...`) from exported process arguments.

### Limitations (What ThieftBlock Cannot Stop Alone)
- **Root or kernel-level malware**: A `root` process can bypass or terminate user-space monitoring unless ThieftBlock is deployed as a privileged `EndpointSecurity` daemon signed with Apple's managed `com.apple.developer.endpoint-security.client` entitlement.
- **User-space `SIGSTOP` timing boundary**: Without the kernel `EndpointSecurity` entitlement, a compiled binary that opens, reads, and transmits a file faster than `EVFILT_PROC` delivery can still race user-space suspension; APFS `atime` and `VNode` layers provide detection in those cases rather than guaranteed pre-read prevention.
- **Malicious browser extensions**: Extensions run inside the signed browser process tree and inherit the browser's authorized owner identity.
- **Network exfiltration & phishing websites**: ThieftBlock monitors local credential access; it is not a network firewall or browser phishing filter.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities or bypasses. Use GitHub's **Report a vulnerability** (Private Vulnerability Reporting) tab on `https://github.com/kolargol/ThieftBlock` so the issue can be triaged and patched prior to disclosure.
