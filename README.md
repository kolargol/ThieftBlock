# ThieftBlock

ThieftBlock is a macOS menu bar app that watches for access to files such as SSH keys, browser profiles and password manager data. You can also add files or folders of your own.

**It can miss reads.** An app can open, read and close a file between scans or before ThieftBlock can pause it. An **Alert only** entry means ThieftBlock did not block access.

## Get started

1. [Download the latest release](https://github.com/kolargol/ThieftBlock/releases/latest), open the disk image and drag ThieftBlock to Applications.
2. Open ThieftBlock and click the shield in the menu bar. For access to more folders, grant **Full Disk Access** in **System Settings → Privacy & Security**.
3. In **Vaults**, choose what to watch. A vault is a monitored path, not an encrypted folder.

## Choose a mode

- **Watch Only** logs activity without interrupting apps.
- **Armed** tries to pause a process that your rules don’t allow. In **Activity**, you can resume it or end it.
- **Strict** tries to end the process without asking. Unsaved work may be lost.
- **Off** turns monitoring off.

Adding a vault does not change permissions. **Harden Permissions** also applies to nested files and folders, including hidden items not listed. An immutable lock limits changes, not reads.

**Protection** refreshes at startup, when opened or reactivated, after wake, and about every 30 minutes while running. It audits shell and cloud credential paths, command histories and custom vault roots. New paths in enabled vaults are checked for file watcher attachment about every 14 seconds while monitoring, subject to the watcher limit. Scanning never changes permissions automatically.

The first persistence scan records a baseline for user and system LaunchAgents, third-party LaunchDaemons, shell profiles, Git configuration and SSH authorized keys. Review changes before marking them reviewed. App signatures are rechecked for installed copies at catalogued paths, including nested code and expected signing identities. These checks do not inventory arbitrary apps or install updates.

## Reviewing an alert

In **Armed** mode, a **Held** alert means ThieftBlock has paused a process. Here, the command suggests that `cat` is trying to read an SSH private key. Choose **Details** in the popup or the menu bar to investigate before deciding.

<p>
  <img src="docs/assets/popup.png" width="58%" alt="Held alert showing the command, target SSH key and signing information" />
  <img src="docs/assets/menu-alert.png" width="38%" alt="Menu bar showing the pending decision and recent activity" />
</p>

In **Activity**, select the event to review the evidence. **Allow Once & Resume** lets the process continue without creating a permanent rule. **Deny & Terminate** ends it.

![Activity grouped by app, with a held command selected and its decision options visible](docs/assets/activity-log.png)

In Settings, **Activity Log Retention** can be set to **1 day**, **3 days** (default), **7 days**, or **Forever**. There is no event-count limit. Shortening retention deletes older history; with **Forever**, memory and disk usage can grow over time. History is encrypted locally and restored when the app restarts. The timeline marks app launches and global protection mode changes. **Purge Activity Log**, available in Activity and Settings, removes saved events and markers after confirmation but keeps live pending decisions. After a restart, past holds are shown only as historical records.

The stored event count includes records in collapsed groups and records hidden by filters. Expand a group to scroll through all its entries, or turn off **Group by app** to see an ungrouped feed. Activity is not a record of every file read.

## Build and test

Open `ThieftBlock.xcodeproj` in Xcode, or run the tests from the project directory:

```sh
xcodebuild -project ThieftBlock.xcodeproj -scheme ThieftBlock -destination 'platform=macOS' test
```

[Security and limitations](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [MIT license](LICENSE)
