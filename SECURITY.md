# Security Policy

## Release scope

Use the [latest published release](https://github.com/kolargol/ThieftBlock/releases/latest) and include the version and build number when reporting a problem. This document describes the current source tree. Incident grouping, investigation and recovery require 1.6.0 or later; they are not in 1.5.8.

## Threat Model & Scope

ThieftBlock is a user-space credential monitor for macOS. The shipped app has neither the managed `com.apple.developer.endpoint-security.client` entitlement nor a privileged system extension. It cannot deny an open before the kernel returns a file descriptor. The in-process EndpointSecurity bridge is a prototype, not a fail-closed protection layer.

### What ThieftBlock Defends Against
- **User-space credential harvesters and rogue scripts**: In Armed mode, ThieftBlock can request suspension (`SIGSTOP`) of unauthorized binaries, scripts, package-manager hooks and CLI agents targeting browser stores, password managers, macOS Keychain, Apple Notes, Messages, shell and cloud credentials, or custom paths. A successful signal request is not proof that the process stopped or that a read was prevented.
- **Short-lived CLI reads & obfuscated payloads**: On `EVFILT_PROC` fork and exec notifications, the monitor checks command arguments, script bodies, symlink targets and Base64 payloads. It can request an early hold for commands such as `cat ~/.ssh/id_ed25519` or `security find-generic-password`.
- **Process impersonation & runtime injection**: Verifies live `Security.framework` code signatures (`SecCodeCopyGuestWithAttributes`), Apple platform binary provenance, vendor Team IDs, and trusted CLI installation directories. Flags `DYLD_INSERT_LIBRARIES`, `ELECTRON_RUN_AS_NODE`, `--remote-debugging-port`, `SSLKEYLOGFILE`, untrusted `PYTHONPATH`/`NODE_OPTIONS`/`GIT_ASKPASS`/`SSH_ASKPASS` hooks, and debugger attaches (`lldb`, `gcore`, `frida`).
- **Update supply-chain tampering**: Enforces HTTPS host pinning (`saturn.onefellow.com`), redirect blocking, strict semantic-version/build anti-downgrade checks, `0700` `lstat`-verified staging, pre-mount SHA-256 and byte-size checks, strict `SecRequirement` Developer ID Team `74K56878JF` verification (`kSecCSCheckAllArchitectures | kSecCSCheckNestedCode | kSecCSStrictValidate`), `Info.plist` anti-replay matching, and explicit user confirmation before installation.

### Security Invariants & Implementation Controls

- Vault matching recognizes `/System/Volumes/Data/` firmlink paths and local Time Machine mounts under `/Volumes/com.apple.TimeMachine.localsnapshots/` (standard `Backups.backupdb` layouts or `Data` / `… - Data` volume names). The CLI guard also checks `mount_apfs -s` and `tmutil restore` from local snapshots as possible access to historical credentials. These checks do not identify arbitrary mounts, external backup layouts or copies by file identity.

- While a decision is pending, a watchdog checks held processes about every 250 ms. After a 100 ms grace period, a runnable or sleeping process triggers birth-time and executable safety checks before `SIGKILL`. Only a prior `SSTOP` observation confirms suspension; otherwise the alert reports an unconfirmed suspension. In the Activity log JSON, `holdEvidence` records the BSD state, observation time, `SIGSTOP` time and, when applicable, first suspension confirmation and `SIGKILL` or `SIGCONT` times (Unix milliseconds). It cannot identify who resumed a process or prevent activity between checks.
- Docker Desktop's `com.docker.backend` is recognized only for `~/.docker/config.json` at its standard `/Applications/Docker.app/Contents/MacOS/com.docker.backend` location with a valid Docker Inc. signature (team `9BNSXJN65R`, bundle `com.docker.docker`). This does not authorize other registry or Git credentials.
- `~/Library/Application Support/ThieftBlock/Config/` is a vault separate from update staging. On first use, the app stores a random HMAC-SHA256 key in the login Keychain and signs the armed defaults. An unsigned legacy `config.json` in the parent directory is left untouched. Choose **Review…** in the menu bar to find the old file and recreate only the vaults and rules you still trust. **Archive Old File…** renames the file to `config.unsigned-<UUID>.json` in the same folder and clears the warning immediately. The archive stays unsigned and is never imported. If you move the file yourself, return to Control Center to refresh the warning. Subsequent launches verify the signed payload before applying any settings. Missing or invalid signed settings or an inaccessible key leave armed defaults and no user rules, with a Control Center warning and saving disabled. Restore the matching signed file and Keychain item, then restart. Integrity protection does not prevent rollback to an older authenticated file or an attack with access to the key.
- **Trust rule pinning**: User allow/deny rules bind executable path, bundle ID, and Team ID; `Allow Once` is restricted to the specific held PID or a single-use 30-second window.
- **GitHub CLI Keychain prompts** — Choosing “Allow for This Session” can reuse the same password lookup across Homebrew `gh` commands from one verified Codex or Copilot runtime process, directly or through one noninteractive `/bin/zsh`. The process can span multiple conversations. ThieftBlock checks the agent identity, both executable hashes and the exact Keychain arguments on each use. Eligible commands include selected PR, issue, run and repository queries and simple REST reads. Token export and unrecognized commands still require separate approval. Choose “Allow Once” to limit access to one lookup.
- **Interactive shells**: A controlling terminal alone does not grant the signal exemption. ThieftBlock checks the direct launcher, optionally through Apple's login process. Recognized hosts include Apple Terminal, the signed iTerm2 app, the Visual Studio Code helper under its signed editor, and root-owned Apple SSH sessions. Other launchers and sessions whose origin cannot be verified remain subject to normal enforcement. Shell interactivity is still shown in the activity log.
- **Interpreter rules**: Permanent allow rules for recognized shells and script runtimes are inactive, including rules saved by older versions. Detection uses executable and process names, not script identity. Renamed or unrecognized runtimes may not be identified. Timed grants remain interpreter-wide within their vault scope; permanent denies still apply.
- **Early holds**: Neither `/Applications` nor `~/Applications` exempts a process from an early hold. Direct file operands can trigger suspension before symlink resolution. Full policy checks still run; a verified owner or matching trust rule can resume automatically. This reduces the window for a read but does not close it.
- **Application profiles**: Brave, Edge, Arc, Opera, Vivaldi, Discord and Telegram Desktop use bundle prefixes and vendor signing teams (see [Installomator package metadata](https://github.com/Installomator/Installomator/tree/main/fragments/labels)). Wallet data for Bitcoin Core, Electrum and Exodus has no implicit owner. Coverage is path-based and does not include every release channel, portable profile or custom wallet location.
- **Signal safety**: Critical system PIDs (`PID <= 1`, `launchd`, `WindowServer`, `tccd`, `securityd`, `loginwindow`, etc.) are never signaled, and signal delivery outcomes are checked.
- **Credential hardening**: Permission and `UF_IMMUTABLE` changes open the target with `O_NOFOLLOW_ANY` and check ownership and type with `fstat`. Regular files must have a single hard link. `fchmod` and `fchflags` operate on the checked descriptor. Immutable flags restrict modification, not reads.
- **Permission repair**: A single-item repair rechecks the audited device, inode, type and proposed mode after confirmation. Directories become `0700`; regular files become `0600` with the existing owner execute bit preserved. Repairing a directory does not recurse. Bulk hardening can include nested and hidden files in custom vaults. These operations change POSIX mode bits, not ACLs.

### Incident evidence and recovery (1.6.0+)

- **Correlation is observation-only.** Activity groups non-routine observations, including Watch Only events, using process identity, birth time and coordinating ancestry. The limits are 45 seconds between events and 180 seconds per group. Restarts and global mode changes separate groups. Events without an attributed reader or actor birth time stay separate. A group can miss related activity or include unrelated work; severity is a review priority, not a finding of compromise.
- **Evidence has limits.** Command arguments show intent. An observed open does not establish that bytes were read, and a socket does not prove a transfer. A neutral evidence note records uncertainty independently of review status. A pre-open denial applies only to that attempt; the current user-space monitor cannot enforce such denials.
- **Review is not enforcement.** Checking a recovery step, marking an investigation resolved or reopening it never changes rules, process decisions or severity. A failed signal can leave a decision pending. New observations joining a reviewed group require another review. Recovery suggestions are not executed automatically.
- **Local history.** CryptoKit derives a separate 256-bit key from the configuration key using HKDF-SHA256 with the context `ThieftBlock Activity History v1`. The store seals the JSON snapshot with AES-GCM and writes it atomically. On load it checks for a regular file owned by the current user and authenticates the ciphertext before decoding. This does not prevent deletion or rollback to an older valid snapshot.
- **Review lifetime.** Incident groups are derived from retained events. Reviews follow supporting event IDs; the checklist follows the newest event. Retention removes associated records as events expire. Purge clears reviews and checklists but keeps live pending decisions. It does not erase exported files or clipboard copies.

### Workspace boundaries

Workspace monitoring is opt-in and reactive. Registration does not recursively harden permissions or poll project files for access times. A temporary approval applies to the registered folder, not to higher-priority vaults inside it. Unresolved targets cannot use workspace grants. Files not separately protected within the folder may be covered by a grant.

Agent labels are attribution hints, not verification of authorship. Dedicated tasks can cover descendant tools; shared hosts require the same tool and host generation. Different extensions using the same tool under one shared host may be indistinguishable. Compact incident exports replace project names with `workspace-N` aliases.

### Transfer audit

Transfer correlation is observation-only. Only the underlying source access is subject to normal vault enforcement. A new writable destination for an already-open source does not consume an approval or trigger another intervention. Volume UUIDs are audit labels, not proof of device authenticity.

An unapproved medium- or high-confidence transfer can be reviewed independently under the same process identity and birth-time requirements as grouped incidents. Resolution does not approve a drive. Redacted investigations retain transfer categories and confidence, not destination paths, labels, filesystem metadata or UUIDs.

Destination discovery uses `getfsstat(MNT_NOWAIT)` for cached mount entries. Volume metadata lookups and sync-folder discovery run off the monitoring path. The existing `PROC_PIDLISTFDS` scan checks for readable (`FREAD`) sources and writable (`FWRITE`) destinations in the same process. Short-lived opens, changes during discovery and descriptors outside the sampled set can be missed. Concurrent descriptors do not establish data flow, and a local sync folder is not evidence of remote delivery.

### Sharing diagnostic information

| Action | What leaves the app |
| --- | --- |
| **Export Report** (JSON schema 3 or text) / **Copy Investigation Report** | An allowlisted projection of the entire group, including events hidden by filters. It omits raw arguments, file and script paths, custom vault names and free-form notes. It can still reveal timestamps, process and ancestor PIDs, built-in vault IDs, recognized system tools, signing metadata, outcomes and recovery recommendations. |
| **Copy Incident Summary** | A shorter overview with timing, coordinator PID, counts, severity, signal titles and exposure summary, without command lines or paths. |
| **Activity → Export JSON**, individual forensic reports and copied commands | Detailed diagnostics. Best-effort filtering covers recognized password flags, bearer credentials, private key blocks and common token formats. Arbitrary arguments, scripts, paths and free text can still contain secrets. |

Prefer the incident report when sharing a group. **Redacted does not mean anonymous or encrypted.** Inspect the output before sending it, and do not attach sensitive logs to public issues.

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
