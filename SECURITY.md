# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |

## Threat Model & Honest Boundaries

ThieftBlock is a **file- and process-level credential defense layer** for macOS.

### What ThieftBlock Defends Against
- **User-space infostealers & rogue scripts** (such as Atomic/AMOS-style credential harvesters, malicious `npm`/`pip`/`cargo` postinstall scripts, and untrusted binaries or AI coding agents) attempting to read browser vaults, password manager databases, macOS Keychain files, or `~/.ssh`, `~/.aws`, `~/.azure`, `~/.kube`, and `~/.gnupg` keys.
- **Keychain CLI & AppleScript Phishing Techniques**: Detects `/usr/bin/security` password extraction (`find-generic-password`, `dump-keychain`, `"Chrome Safe Storage"`) and `osascript` hidden-answer spoofing dialogs.
- **App Impersonation & Flag Abuse**: Verifies Apple `Security.framework` code signatures and Team IDs on protected browsers and password managers, and flags dangerous runtime flags (`DYLD_INSERT_LIBRARIES`, `ELECTRON_RUN_AS_NODE`, `--remote-debugging-port`).

### What ThieftBlock Cannot Stop on Its Own
- **Process signals are best effort**: A held or stopped process verdict requires an accepted signal; it does not prove a read was prevented. A failed or skipped intervention is shown as **not enforced**, with its reason. A kernel-denied open is recorded separately from sending a kill signal.
- Signal safeguards check the live executable path, not the event's display name. PID 0/1, the guard itself, and critical executables on read-only macOS system paths are protected. The MacGPG agent exception requires a root-controlled installation. Allow/deny actions can signal only the matching tracked hold (PID, start time, executable, hold token); other alerts can set rules for future access. macOS PID-based signals still have a narrow race between identity lookup and delivery.
- **Root or kernel-level malware**: A process running as `root` can signal or terminate user-space processes unless ThieftBlock is deployed as a privileged `EndpointSecurity` daemon signed with Apple's managed `com.apple.developer.endpoint-security.client` entitlement.
- **Malicious browser extensions**: Extensions execute inside the browser's own signed process tree.
- **Phishing websites & network exfiltration**: ThieftBlock guards local secret storage—it is not a network firewall or browser anti-phishing filter.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities or bypasses. Use GitHub's **Report a vulnerability** (Private Vulnerability Reporting) tab on this repository so the issue can be triaged and patched before disclosure.
