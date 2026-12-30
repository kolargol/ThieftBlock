# ThieftBlock

ThieftBlock is a Swift and SwiftUI menu bar app for macOS 14+ (Apple silicon and Intel). It monitors access to SSH keys, browser profiles, local mail data, password manager files, cloud credentials and custom paths. A *vault* is a set of monitored files or folders. Adding a vault leaves the files and their permissions unchanged.

[Latest release](https://github.com/kolargol/ThieftBlock/releases/latest) · [Security model and limitations](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [MIT license](LICENSE)

This README describes the current source. The app runs as the logged-in user. Full Disk Access improves visibility into restricted folders.

**Monitoring is reactive.** ThieftBlock has no EndpointSecurity system extension. A process can read and close a file between scans or before a suspension takes effect. An alert alone does not mean access was blocked.

![Activity with dated events, grouped files and a Keychain request in the inspector](docs/assets/activity.png)

Here a language server requested a Keychain lookup. The event identifies the caller, not whether Keychain returned a password.

## Mail clients

Version 1.7.0 adds seven built-in **Mail Clients** vaults. ThieftBlock detects supported apps and their standard local data folders automatically. Each new vault defaults to **Armed (Hold & Ask)**, subject to your global protection mode.

| Mail client | Local data covered by default |
| --- | --- |
| Apple Mail | Mail store, message indexes and Mail Downloads |
| Proton Mail | The `Proton Mail` and `protonmail` folders in Application Support |
| Thunderbird | Profiles and `profiles.ini` |
| Microsoft Outlook | Outlook profiles in the Office group container and app data in the Outlook container |
| Spark Mail | Spark Desktop data, the shared group container and Spark’s Application Support folder |
| Superhuman | Local application data |
| MailMate | Local application data |

In **Vaults**, search for a client to see its [monitored paths](ThieftBlock/Security/VaultCatalog.swift) or change its mode. If you keep a profile outside those paths, add it as a custom vault. Full Disk Access may be needed for macOS to expose protected folders.

Use **Activity → Mail Clients** to see which processes accessed mail files. ThieftBlock checks the identities of supported clients and their helpers. If an incident involves mail data, the recovery checklist suggests reviewing account sessions, forwarding rules and recent verification messages.

## How detection works

- **Process lifecycle.** `kqueue` notifications (`EVFILT_PROC`) track forks, executable changes and exits. Command arguments and script inspection can identify a sensitive target before it appears in a descriptor scan.
- **Open files.** The monitor periodically samples file descriptors with `libproc` and matches vnode paths against vaults. `EVFILT_VNODE` changes trigger additional scans, not read notifications. A change in access time alone cannot identify a reader.
- **Policy.** The app checks executable paths, code signatures, bundle and Team IDs against known owners and user rules. **Watch Only** logs activity. **Armed** requests suspension (`SIGSTOP`) pending a decision to resume (`SIGCONT`) or terminate (`SIGKILL`). **Strict** requests termination without prompting and can cause data loss. **Off** disables monitoring.

<img src="docs/assets/alert.png" width="440" alt="Held cp command naming an SSH private key and the T7 drive">

The SSH vault policy triggered this hold. The `cp` arguments identify the intended destination, not a completed copy.

## AI workspaces

Opt-in project monitoring uses process ancestry to associate editors, coding agents, MCP servers and child tools with a task. Attribution can be ambiguous on shared IDE hosts. Temporary approvals are scoped to the workspace and do not override separate credential vaults. This is not a sandbox.

## Transfer audit

ThieftBlock correlates protected sources with removable drives, mounted shares and local sync folders. Explicit command operands provide high-confidence intent. The same descriptor scan checks for readable sources and writable destinations; matching filenames strengthen that association. Neither simultaneous opens nor a local sync-folder write proves remote delivery.

Transfer detection never signals a process. Drive approvals use filesystem UUIDs and do not grant source access.

![Investigation timeline for a copy command targeting an unapproved removable drive](docs/assets/investigation.png)

Here `cp` named `secrets.txt` and an unapproved drive. The timeline distinguishes a confirmed pause from a request to resume.

## Incidents and local history

Expand a folder in **Activity** to inspect repeated accesses, including alert-only events and access-time changes with an unknown reader. You can mute alert-only popups for a target or an entire vault and remove the mute in **Rules**. Muted observations remain in Activity and eligible events still contribute to incidents. Holds and blocks still trigger alerts.

Related events are grouped by process identity, birth time and ancestry, with a maximum gap of 45 seconds and a total span of 180 seconds. A single medium- or high-confidence transfer to an unapproved destination can form an incident if the process is identified. Resolution records a review without changing policy or releasing a hold.

Activity history, review timestamps and recovery progress are encrypted locally with AES-GCM. Restored holds are historical records, not live decisions. Redacted incident reports (text or schema-3 JSON) omit paths, raw arguments and drive identifiers but retain timestamps, PIDs and signing metadata. **The full Activity JSON export can contain sensitive data.**

## Self-Guard

**Self-Guard** is disabled by default in **Settings**, and enabling it is strongly recommended. Because ThieftBlock runs as the logged-in user, any process under the same account could otherwise terminate it with `kill`, `osascript` or synthetic UI events before reading protected files.

When enabled, Self-Guard installs a minimal `root` LaunchDaemon (`thieftblock-guardd`), ignores catchable termination and job-control stop signals in-process, blocks external `kAEQuitApplication` events unless sent by `loginwindow` during logout or shutdown, rejects synthetic Accessibility and `CGEvent` clicks on sensitive controls, and requires Touch ID or the macOS account password to quit or disarm. If ThieftBlock is killed with `SIGKILL`, suspended with `SIGSTOP` or deleted from `/Applications`, the daemon resumes or relaunches it from a root-owned signature-verified backup and blocks downgrades to older releases. A process with `root` privileges can still unload the LaunchDaemon.

<img src="docs/assets/term-block.png" width="440" alt="Self-Guard alert after blocking an external termination signal sent to ThieftBlock.app">

Standard POSIX signal delivery does not expose the sender’s PID to user space, so intercepted signals report `PID 0`.

## System checks

Credential audits are read-only. A single-item repair rechecks the device and inode before `fchmod`; bulk hardening can recurse into custom vaults. Separate checks verify known app signatures and compare startup items, shell profiles, Git configuration and SSH authorized keys against a local baseline.

## Build and test

Open [ThieftBlock.xcodeproj](ThieftBlock.xcodeproj) in Xcode or run:

```sh
xcodebuild -project ThieftBlock.xcodeproj -scheme ThieftBlock -destination 'platform=macOS' test
```
