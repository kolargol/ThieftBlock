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
- **App Impersonation & Flag Abuse**: Verifies the running actor with `SecCodeCheckValidity`, using the full event audit token for EndpointSecurity and a live PID lookup for user-space monitoring. Signer checks never use a pathname, modification time, or cached offline identity report. An unavailable signer grants no signer-based exception; a watched ES open is denied if its actor cannot be identified. The guard also checks Team IDs and flags dangerous runtime options (`DYLD_INSERT_LIBRARIES`, `ELECTRON_RUN_AS_NODE`, `--remote-debugging-port`).

### What ThieftBlock Cannot Stop on Its Own
- **Root or kernel-level malware**: A process running as `root` can signal or terminate user-space processes unless ThieftBlock is deployed as a privileged `EndpointSecurity` daemon signed with Apple's managed `com.apple.developer.endpoint-security.client` entitlement.
- **Malicious browser extensions**: Extensions execute inside the browser's own signed process tree.
- **Phishing websites & network exfiltration**: ThieftBlock guards local secret storage—it is not a network firewall or browser anti-phishing filter.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities or bypasses. Use GitHub's **Report a vulnerability** (Private Vulnerability Reporting) tab on this repository so the issue can be triaged and patched before disclosure.
