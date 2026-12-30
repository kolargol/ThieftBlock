# ThieftBlock

ThieftBlock is a Swift and SwiftUI menu bar app for macOS 14+ (Apple silicon and Intel). It monitors access to SSH keys, browser profiles, local mail data, password manager files, cloud credentials and custom paths. A *vault* is a set of monitored files or folders. Adding a vault leaves the files and their permissions unchanged.

[Latest release](https://github.com/kolargol/ThieftBlock/releases/latest) · [Security model and limitations](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [MIT license](LICENSE)

This README describes the current source. The menu bar app runs as the logged-in user. Full Disk Access improves visibility into restricted folders. Optional [Self-Guard](#self-guard) adds a privileged helper that can restart the app after an unexpected exit.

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

<img src="docs/assets/alert.png" width="480" alt="ThieftBlock holding cp as it attempts to copy id_ed25519 to the T7 drive">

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

Self-Guard helps keep ThieftBlock running if another process tries to stop it. It’s **off by default** in v1.7.1. Move the signed app to **Applications**, open **Settings → Self-Guard**, then approve the administrator prompt. This installs a root LaunchDaemon (`thieftblock-guardd`). The menu bar app continues to run as your user.

**When will I need to authenticate?** Use Touch ID or your macOS password to quit, turn off Self-Guard, switch protection to **Off**, or move from **Armed** or **Strict** to **Watch Only**. Both the menu bar and Control Center apply these checks. Removing the helper also requires administrator approval.

| Status in Settings | What it means | What to do |
| --- | --- | --- |
| **Active** | The helper is monitoring this instance and has verified its backup. | No action needed. Your global mode still controls file monitoring. |
| **Paused** | You authorized a quit. | Reopen ThieftBlock to resume, or sign in again. |
| **Degraded** | The app could not confirm monitoring, backup integrity or recovery. | Choose **Repair…** in Settings, approve the administrator prompt and check for **Active**. |

<img src="docs/assets/term-block.png" width="440" alt="Self-Guard notice confirming that ThieftBlock ignored SIGTERM">

Choose **Review Activity** to inspect the event. In Activity, `PID 0` indicates an unidentified sender.

### Recovery and limits

- ThieftBlock rejects external quit requests except verified macOS logout and shutdown events. It also checks for simulated clicks on sensitive controls.
- If the app is suspended (`SIGSTOP`), the helper can resume it. After a crash or force quit (`SIGKILL`), it tries to relaunch the app and retries failed launches with increasing delays.
- If the app is missing, modified or older than the accepted version at relaunch, the helper can restore a verified, root-owned backup or launch it directly. Automatic helper upgrades require a newer version and a matching digest in the signed app.

**Monitoring can be interrupted during recovery.** A process with root privileges can unload the helper. To uninstall, turn off Self-Guard in Settings before deleting the app.

## System checks

Credential audits are read-only. A single-item repair rechecks the device and inode before `fchmod`; bulk hardening can recurse into custom vaults. Separate checks verify known app signatures and compare startup items, shell profiles, Git configuration and SSH authorized keys against a local baseline.

## Build and test

Open [ThieftBlock.xcodeproj](ThieftBlock.xcodeproj) in Xcode or run:

```sh
xcodebuild -project ThieftBlock.xcodeproj -scheme ThieftBlock -destination 'platform=macOS' test
```
