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

## Finding controls and system checks

The Control Center remembers its window size across launches and opens centered on the active display.

- **Monitoring**: review decisions in **Activity**. Change the mode, run a self-test, manage the decoy and check monitoring status in **Protection**.
- **Access & Data**: manage **Vaults**, **Rules**, **AI Workspaces** and **Transfer Audit** directly from the sidebar.
- **System Checks**: open **File Permissions**, **App Signatures** or **Startup Items** to refresh that check. Search permissions and startup items by name or path, or show only insecure files or changed entries. Clear filters before hardening all permissions and clear search before marking all startup changes reviewed.

Sidebar badges show pending decisions in **Activity**, insecure permission entries, failed app identity checks and startup changes awaiting review.

**File Permissions** audits shell and cloud credential paths, command histories and custom vault roots. Adding a vault or scanning never changes permissions automatically. Click **Fix** on a permission warning to review the path and proposed mode. This changes only that item, not the contents of a folder. Owner execute permission is preserved. Warnings about configuration content, ownership or unsafe links cannot be fixed by changing permissions. **Harden Permissions** remains a separate bulk action that also applies to nested custom vault files and folders, including hidden items not listed. An immutable lock limits changes, not reads.

Full checks run at startup, when **Protection** is opened or reactivated, after wake, and about every 30 minutes while running. New paths in enabled vaults are checked for file watcher attachment about every 14 seconds while monitoring, subject to the watcher limit.

The first **Startup Items** scan records a baseline for user and system LaunchAgents, third-party LaunchDaemons, shell profiles, Git configuration and SSH authorized keys. Review changes before marking them reviewed. **App Signatures** checks installed copies at catalogued paths, including nested code and expected signing identities. These checks do not inventory arbitrary apps or install updates.

## Reviewing an alert

In **Armed** mode, a **Held** alert means ThieftBlock has paused a process. Here, the command suggests that `cat` is trying to read an SSH private key. Choose **Details** in the popup or the menu bar to investigate before deciding.

<p>
  <img src="docs/assets/popup.png" width="58%" alt="Held alert showing the command, target SSH key and signing information" />
  <img src="docs/assets/menu-alert.png" width="38%" alt="Menu bar showing the pending decision and recent activity" />
</p>

In **Activity**, select the event to review the evidence. **Allow Once & Resume** lets the process continue without creating a permanent rule. **Deny & Terminate** ends it.

### Investigating incidents (1.6.0 and later)

**Grouping** lets you group routine activity by app and related security observations independently. The preferences are remembered. Related events share a process identity or coordinating ancestor, with at most 45 seconds between observations and 180 seconds per group. App restarts and mode changes separate groups. Older records without process birth times remain separate.

**Incidents** shows elevated and high-priority groups; **High-priority incidents** shows only the latter. Low-priority repeats appear as related activity in the regular feed. Expand a group to inspect individual events. Search and filters narrow the visible rows without changing the group's severity, detailed evidence or copied summary. A summary can include events hidden by the filter. Correlation never signals processes or changes decisions. Command intent is not proof of a transfer, and a suspension request is not a confirmed suspension.

Select a group and choose **Investigate…** to review pending decisions, affected vaults, a recovery checklist, the chronological timeline, signatures and process ancestry. **Review pending process** jumps to the decision in Activity. A command mentioning Keychain does not tell us whether it returned a password. That uncertainty is evidence, not a task. After **Mark Resolved**, the evidence note and checklist stay available in collapsed sections.

**Mark Resolved** records a review, not a safety verdict. It never approves an app, changes severity or releases a held process. Use **Unresolved incidents**, **Resolved incidents** or **New activity since review** to follow up. New events joining a reviewed group require another review. Checklist progress is independent of resolution and follows the newest supporting event. Progress and reviews are stored in encrypted history and removed with their events or on purge.

**Export Report** creates a redacted JSON or text report for the complete group, including events hidden by filters. Incident reports omit raw arguments, personal paths, custom vault names and free-form notes. They retain timestamps, PIDs, built-in vault identifiers, recognized system tools and selected signing metadata. Review these details before sharing. The separate Activity-wide JSON export is not this redacted report.

In JSON schema 3, consecutive events with identical details share one `timeline[].context`. Each entry in `timeline[].events` retains its own timestamp and PID. A missing `pending` field means no process decision is pending for those events. Resolved reports omit recovery suggestions except for genuinely pending decisions.

![Activity grouped by app, with a held command selected and its decision options visible](docs/assets/activity-log.png)

### AI agent workspaces

In **AI Workspaces**, add an existing project folder. **Watch Only** records first access in Activity and groups repeated observations from the same session. **Armed** can pause unexpected processes, including ordinary developer tools. Use **Allow Once** or approve a task for the session, 5 minutes, 15 minutes or 1 hour. Resolve pending holds before removing a workspace.

This is not a sandbox. Protect sensitive project files separately as custom vaults. Agent names are inferred from process context; **Unknown** means that context was insufficient.

### Transfer audit

Use **Activity → Transfers** to review possible copies from protected sources to removable drives, mounted shares and local sync folders. The inspector shows the source, destination, process and confidence. Command arguments show intent; open descriptors do not prove that bytes moved or that a cloud provider uploaded anything.

A single medium- or high-confidence observation from an identified process targeting an unapproved destination can open an incident. Low-confidence observations need related activity. **Transfers** groups related events even when grouping is off in the main feed. Choose **Investigate…** to review the supporting timeline and destination-specific checklist. **Mark Resolved** records your review without approving the destination. Related activity after review appears under **New activity since review**.

Redacted reports include the destination category, approval at observation time, confidence, evidence basis and delivery state (`timeline[].context.transfer` in JSON schema 3). They exclude destination names, paths, volume identifiers and provider metadata.

In **Transfer Audit**, approve or revoke a removable drive by filesystem UUID. Approval marks expected destinations in the audit; it never grants access to a vault. Drives without a UUID can still be observed.

### Activity history

Activity shows the local date and time for every event. A collapsed group shows its latest timestamp. Drag the column header dividers or the edge of the inspector to resize them. Widths are remembered across launches; double-click a divider to restore its default.

In Settings, **Activity Log Retention** can be set to **1 day**, **3 days** (default), **7 days**, or **Forever**. There is no event-count limit. Shortening retention deletes older history; with **Forever**, memory and disk usage can grow over time. History is encrypted locally and restored when the app restarts. The timeline marks app launches and global protection mode changes. **Purge Activity Log**, available in Activity and Settings, removes saved events and markers after confirmation but keeps live pending decisions. After a restart, past holds are shown only as historical records.

The stored event count includes records in collapsed groups and records hidden by filters. Select **All Activity** and turn off both options in **Grouping** to see an ungrouped feed. Activity is not a record of every file read.

## Build and test

Open `ThieftBlock.xcodeproj` in Xcode, or run the tests from the project directory:

```sh
xcodebuild -project ThieftBlock.xcodeproj -scheme ThieftBlock -destination 'platform=macOS' test
```

[Security and limitations](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [MIT license](LICENSE)
