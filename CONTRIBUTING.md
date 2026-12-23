# Contributing to ThieftBlock

Thank you for contributing to **ThieftBlock**!

## Requirements

- macOS 14.0 (Sonoma) or newer
- Xcode 16+ (tested with Xcode 27.2 / Swift 6)

## Local Development

1. Clone the repository and open `ThieftBlock.xcodeproj` in Xcode:
   ```bash
   open ThieftBlock.xcodeproj
   ```
2. The `Debug` configuration uses local ad-hoc signing (`CODE_SIGN_IDENTITY = "-"`), so you can build and run tests immediately without configuring an Apple Developer Team ID.
3. Run the full unit and live process-interception test suite before opening a Pull Request:
   ```bash
   xcodebuild -project ThieftBlock.xcodeproj -scheme ThieftBlock -destination 'platform=macOS' test
   ```

## Architecture Guidelines

- **Tray-Only Policy**: ThieftBlock runs strictly as a macOS menu bar tray agent (`LSUIElement = true`, `.accessory` activation policy). Never switch activation policy to `.regular` or add a Dock icon.
- **Zero Main-Thread Blocking**: Cryptographic signature checks (`SecStaticCodeCheckValidity`) and `libproc` FD table scans must run off `@MainActor`.
- **Activity and investigations**: Correlate retained history before filtering in `ActivityTimeline`. Keep full investigation preparation and report generation in `IncidentInvestigationStore`, not SwiftUI rendering. Review and checklist actions must never approve an app or change a process decision.
- **Report privacy**: Use the allowlisted projection in `IncidentReportExporter` for both formats. Never serialize `AccessEvent` directly into an incident report. Test synthetic sensitive fields in English and Polish, including clipboard output, and verify restart, retention and purge behavior in `IncidentResponseTests`. See [Security and limits](SECURITY.md#sharing-diagnostic-information).
- **Safe Process Signaling**: Never send `SIGSTOP` or `SIGKILL` to protected macOS system daemons (`launchd`, `WindowServer`, `secd`, `AuthenticationServicesAgent`, `mdworker_shared`, `backupd`). Keep `ProcessInterceptor.protectedSystemNames` updated when adding system integrations.
