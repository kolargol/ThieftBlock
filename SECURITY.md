# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.3.x   | Yes       |
| < 1.3.0 | No        |

## Threat Model & Scope

ThieftBlock is a user-space credential monitor for macOS. The shipped app has neither the managed `com.apple.developer.endpoint-security.client` entitlement nor a privileged system extension. It cannot deny an open before the kernel returns a file descriptor. The in-process EndpointSecurity bridge is a prototype, not a fail-closed protection layer.

### What ThieftBlock Defends Against
- **User-space credential harvesters and rogue scripts**: Detects and suspends (`SIGSTOP`) unauthorized binaries, scripts, package-manager hooks (`npm`/`pip`/`brew`/`cargo`), and CLI agents attempting to read browser stores (Safari, Chrome, Firefox), password manager vaults (1Password, Proton Pass), macOS Keychain, Apple Notes, Messages (`chat.db`), or shell/cloud credentials (`~/.ssh`, `SSH_AUTH_SOCK`, `~/.aws`, `~/.s3cfg`, `~/.azure`, `~/.kube`, `~/.gnupg`, `~/.npmrc`, `~/.netrc`, `~/.git-credentials`, custom paths).
- **Short-lived CLI reads & obfuscated payloads**: On `EVFILT_PROC` fork and exec notifications, the monitor checks command arguments, script bodies, symlink targets and Base64 payloads. It can request an early hold for commands such as `cat ~/.ssh/id_ed25519` or `security find-generic-password`.
- **Process impersonation & runtime injection**: Verifies live `Security.framework` code signatures (`SecCodeCopyGuestWithAttributes`), Apple platform binary provenance, vendor Team IDs, and trusted CLI installation directories. Flags `DYLD_INSERT_LIBRARIES`, `ELECTRON_RUN_AS_NODE`, `--remote-debugging-port`, `SSLKEYLOGFILE`, untrusted `PYTHONPATH`/`NODE_OPTIONS`/`GIT_ASKPASS`/`SSH_ASKPASS` hooks, and debugger attaches (`lldb`, `gcore`, `frida`).
- **Update supply-chain tampering**: Enforces HTTPS host pinning (`saturn.onefellow.com`), redirect blocking, strict semantic-version/build anti-downgrade checks, `0700` `lstat`-verified staging, pre-mount SHA-256 and byte-size checks, strict `SecRequirement` Developer ID Team `74K56878JF` verification (`kSecCSCheckAllArchitectures | kSecCSCheckNestedCode | kSecCSStrictValidate`), `Info.plist` anti-replay matching, and explicit user confirmation before installation.

### Security Invariants & Implementation Controls

- Vault matching recognizes `/System/Volumes/Data/` firmlink paths and local Time Machine mounts under `/Volumes/com.apple.TimeMachine.localsnapshots/` (standard `Backups.backupdb` layouts or `Data` / `… - Data` volume names). The CLI guard also checks `mount_apfs -s` and `tmutil restore` from local snapshots as possible access to historical credentials. These checks do not identify arbitrary mounts, external backup layouts or copies by file identity.

- While a decision is pending, a watchdog checks held processes about every 250 ms. After a 100 ms grace period, a runnable or sleeping process triggers birth-time and executable safety checks before `SIGKILL`. Only a prior `SSTOP` observation confirms suspension; otherwise the alert reports an unconfirmed suspension. Exported `holdEvidence` records the BSD state, observation time, `SIGSTOP` time and, when applicable, first suspension confirmation and `SIGKILL` or `SIGCONT` times (Unix milliseconds). It cannot identify who resumed a process or prevent activity between checks.
- Docker Desktop's `com.docker.backend` is recognized only for `~/.docker/config.json` at its standard `/Applications/Docker.app/Contents/MacOS/com.docker.backend` location with a valid Docker Inc. signature (team `9BNSXJN65R`, bundle `com.docker.docker`). This does not authorize other registry or Git credentials.
- `~/Library/Application Support/ThieftBlock/Config/` is a vault separate from update staging. On first use, the app trusts an existing legacy `config.json` in the parent directory once, migrates it, and stores a random HMAC-SHA256 key in the login Keychain. Subsequent launches verify the signed payload before applying any settings. Missing or invalid signed settings or an inaccessible key leave armed defaults and no user rules, with a Control Center warning and saving disabled. Restore the matching signed file and Keychain item, then restart. Integrity protection does not prevent rollback to an older authenticated file or an attack with access to the key.
- **Trust rule pinning**: User allow/deny rules bind executable path, bundle ID, and Team ID; `Allow Once` is restricted to the specific held PID or a single-use 30-second window.
- **Interpreter rules**: Permanent allow rules for recognized shells and script runtimes are inactive, including rules saved by older versions. Detection uses executable and process names, not script identity. Renamed or unrecognized runtimes may not be identified. Timed grants remain interpreter-wide within their vault scope; permanent denies still apply.
- **Early holds**: Neither `/Applications` nor `~/Applications` exempts a process from an early hold. Direct file operands can trigger suspension before symlink resolution. Full policy checks still run; a verified owner or matching trust rule can resume automatically. This reduces the window for a read but does not close it.
- **Application profiles**: Brave, Edge, Arc, Opera, Vivaldi, Discord and Telegram Desktop use bundle prefixes and vendor signing teams (see [Installomator package metadata](https://github.com/Installomator/Installomator/tree/main/fragments/labels)). Wallet data for Bitcoin Core, Electrum and Exodus has no implicit owner. Coverage is path-based and does not include every release channel, portable profile or custom wallet location.
- **Signal safety**: Critical system PIDs (`PID <= 1`, `launchd`, `WindowServer`, `tccd`, `securityd`, `loginwindow`, etc.) are never signaled, and signal delivery outcomes are checked.
- **Symlink-safe hardening**: Permission hardening (`0700`/`0600`) and BSD `UF_IMMUTABLE` (`chflags uchg`) operations open paths with `O_SYMLINK` and operate via `fstat`/`fchmod`/`fchflags` to avoid symlink-following attacks.
- **Log export redaction**: Saved and copied JSON, forensic reports and copied command lines use the same argument filter for recognized password flags, bearer credentials, private key blocks and common API token formats. This is best effort, not a guarantee that arbitrary scripts, paths or free text contain no secrets. Review before sharing.

### Limitations (What ThieftBlock Cannot Stop Alone)
- **Monitor tampering**: A process running as the same user can stop or kill the app, unload its LaunchAgent or resume a held process. Root and kernel-level attackers are outside the threat model.
- **Timing**: Fork and exec notifications do not block execution. A fast reader may finish before `SIGSTOP`. Processes missed at launch may run until the next watcher resync (nominally 400 ms). A long-running process can open, read and close a file between descriptor scans (nominally 900 ms). Neither interval is a hard deadline.
- **Read visibility**: `EVFILT_VNODE` reports file changes, not reads. It schedules extra scans. APFS access times may not change on every read and cannot establish which process read a file.
- **Malicious browser extensions**: Extensions run inside the signed browser process tree and inherit the browser's authorized owner identity.
- **Network exfiltration & phishing websites**: ThieftBlock monitors local credential access; it is not a network firewall or browser phishing filter.

### Planned EndpointSecurity System Extension

This design is future work. Do not run the menu-bar app as root. Adding an entitlement alone would still leave synchronous signature and ancestry inspection on the prototype's authorization path.

1. **Deployment and isolation**: Obtain Apple's managed entitlement and ship a separately signed, privileged system extension. Require macOS activation approval and Full Disk Access. Keep UI and prompts in the unprivileged app. Authenticate XPC peers by audit token and signing requirement, validate policy updates and keep the last accepted policy in extension-owned storage.
2. **Prepare decisions**: Use `NOTIFY_EXEC` to populate a bounded identity cache keyed by process generation (audit token), executable identity and policy version. Invalidate on exec, exit and policy changes. Perform expensive signature and ancestry checks outside authorization callbacks. Publish immutable snapshots of vault paths, modes and rules.
3. **Authorize opens**: For `AUTH_OPEN`, match the target and requested flags against the snapshot. Respond exactly once with `es_respond_flags_result` before the message deadline, reserving a safety margin. Never wait for disk I/O, UI, XPC or signature inspection. For a protected path in Armed or Strict mode, deny unknown identities, cache misses and unresolved decisions; allow unrelated, disabled and watch-only opens. Do not cache temporary grants in the kernel. In Armed mode, prompt asynchronously after denial and let the user authorize a retry.
4. **Failure and rollout**: Report missing permissions, subscription failures and disconnects as degraded user-space protection, never as kernel enforcement. Test cache invalidation, PID reuse, missing or truncated paths, recursion, app disconnects and extension restart. Measure callback latency against each deadline under load and verify short-lived and long-running readers with live tests before enabling enforcement. `AUTH_OPEN` alone does not revoke existing descriptors or prevent reads through inherited ones.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities or bypasses. Use GitHub's **Report a vulnerability** (Private Vulnerability Reporting) tab on `https://github.com/kolargol/ThieftBlock` so the issue can be triaged and patched prior to disclosure.
