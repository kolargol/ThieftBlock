import Foundation
import SwiftUI
import XCTest
@testable import ThieftBlock

final class VaultCatalogTests: XCTestCase {
    func testDefaultVaultCatalogCoversRequiredCategoriesAndTargets() {
        let vaults = VaultCatalog.defaultVaults()
        let ids = Set(vaults.map(\.id))

        // Browsers: Safari, Firefox, Chrome
        XCTAssertTrue(ids.contains("browser.safari"))
        XCTAssertTrue(ids.contains("browser.firefox"))
        XCTAssertTrue(ids.contains("browser.chrome"))

        // Mail Clients: Apple Mail, Proton Mail, Thunderbird, Outlook, Spark, Superhuman, MailMate
        for mailID in [
            "mail.apple", "mail.protonmail", "mail.thunderbird",
            "mail.outlook", "mail.spark", "mail.superhuman", "mail.mailmate"
        ] {
            let vault = vaults.first { $0.id == mailID }
            XCTAssertNotNil(vault, "Missing built-in mail vault \(mailID)")
            XCTAssertEqual(vault?.category, .mailClient)
        }

        // Password Managers & Keychain: 1Password, Proton Pass, macOS Keychain
        XCTAssertTrue(ids.contains("pm.1password"))
        XCTAssertTrue(ids.contains("pm.protonpass"))
        XCTAssertTrue(ids.contains("pm.keychain"))

        // Common Shell & Cloud Credentials: .ssh, .aws, .azure, .kube/gcloud, .gnupg, tokens
        XCTAssertTrue(ids.contains("shell.ssh"))
        XCTAssertTrue(ids.contains("shell.aws"))
        XCTAssertTrue(ids.contains("shell.azure"))
        XCTAssertTrue(ids.contains("shell.cloudkube"))
        XCTAssertTrue(ids.contains("shell.gnupg"))
        XCTAssertTrue(ids.contains("shell.tokens"))
    }

    func testResolvedPathsExpandTildeAgainstProvidedHomeDirectory() {
        let vaults = VaultCatalog.defaultVaults()
        let fakeHome = "/Users/alice"

        let sshVault = vaults.first { $0.id == "shell.ssh" }
        XCTAssertEqual(sshVault?.resolvedPaths(homeDirectory: fakeHome), ["/Users/alice/.ssh"])

        let awsS3Vault = vaults.first { $0.id == "shell.aws" }
        XCTAssertEqual(
            awsS3Vault?.resolvedPaths(homeDirectory: fakeHome),
            ["/Users/alice/.aws", "/Users/alice/.s3cfg", "/Users/alice/.terraform.d/credentials.tfrc.json"]
        )
        XCTAssertEqual(awsS3Vault?.ownerMatcher.allowedExecutableNames.contains("s3cmd"), false)

        let chromeVault = vaults.first { $0.id == "browser.chrome" }
        XCTAssertEqual(
            chromeVault?.resolvedPaths(homeDirectory: fakeHome),
            ["/Users/alice/Library/Application Support/Google/Chrome"]
        )

        let keychainVault = vaults.first { $0.id == "pm.keychain" }
        XCTAssertEqual(
            keychainVault?.resolvedPaths(homeDirectory: fakeHome),
            ["/Users/alice/Library/Keychains", "/Library/Keychains"]
        )
    }

    func testProfileAccessRequiresMatchingVendorAndBundle() throws {
        let home = "/Users/alice"
        let engine = PolicyEngine()
        let vaults = VaultCatalog.defaultVaults()
        let profiles = [
            ("browser.brave", "BraveSoftware/Brave-Browser/Profile 2/Login Data", "com.brave.Browser", "KL8N8XSYF4"),
            ("browser.edge", "Microsoft Edge/Default/Network/Cookies", "com.microsoft.edgemac.helper", "UBF8T346G9"),
            ("browser.arc", "Arc/User Data/Default/Login Data", "company.thebrowser.Browser", "S6N382Y83G"),
            ("browser.opera", "com.operasoftware.Opera/Cookies", "com.operasoftware.Opera", "A2P9LX4JPN"),
            ("browser.vivaldi", "Vivaldi/Profile 1/Login Data", "com.vivaldi.Vivaldi", "4XF3XNRN6Y"),
            ("pm.telegram", "Telegram Desktop/tdata/key_datas", "org.telegram.desktop", "6N38VWS5BX"),
            ("pm.discord", "discord/Local Storage/leveldb/000123.ldb", "com.hnc.Discord", "53Q6R32WPB")
        ]
        for (id, relative, bundle, team) in profiles {
            let path = "\(home)/Library/Application Support/\(relative)"
            func check(_ bundleID: String, _ teamID: String) -> PolicyDecision? {
                let actor = ProcessInfoRecord(
                    pid: 412, executablePath: "/Applications/Client.app/Contents/MacOS/Client", processName: "Client",
                    codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, bundleID: bundleID, teamID: teamID)
                )
                return engine.evaluateFileAccess(actor: actor, touchedPath: path, vaults: vaults, rules: [], homeDirectory: home)
            }
            let owner = try XCTUnwrap(check(bundle, team), id)
            XCTAssertEqual(owner.vault.id, id)
            XCTAssertEqual(owner.verdict, .allowed, id)
            XCTAssertEqual(check(bundle, "OTHERTEAM")?.verdict, .held, id)
            XCTAssertEqual(check("org.example.unrelated", team)?.verdict, .held, id)
        }
        let lite = "\(home)/Library/Containers/org.telegram.desktop/Data/Library/Application Support/Telegram Desktop/tdata/key_datas"
        XCTAssertEqual(engine.matchingVault(forPath: lite, in: vaults, homeDirectory: home)?.id, "pm.telegram")
        XCTAssertNil(engine.matchingVault(forPath: "\(home)/Library/Application Support/discord/logs/debug.log", in: vaults, homeDirectory: home))
    }

    func testWalletDataRequiresExplicitApprovalAndExcludesBlockchain() {
        let home = "/Users/alice"
        let engine = PolicyEngine()
        let vaults = VaultCatalog.defaultVaults()
        let support = "\(home)/Library/Application Support"
        for (name, path) in [
            ("Bitcoin", "\(support)/Bitcoin/wallets/personal/wallet.dat"),
            ("Bitcoin", "\(support)/Bitcoin/wallet.dat"),
            ("Electrum", "\(home)/.electrum/wallets/default_wallet"),
            ("Exodus", "\(support)/Exodus/exodus.wallet/seed.seco"),
            ("Exodus", "\(support)/Exodus/backups/wallet/backup")
        ] {
            let actor = ProcessInfoRecord(pid: 413, executablePath: "/tmp/\(name)", processName: name)
            let decision = engine.evaluateFileAccess(actor: actor, touchedPath: path, vaults: vaults, rules: [], homeDirectory: home)
            XCTAssertEqual(decision?.vault.id, "wallet." + name.lowercased(), path)
            XCTAssertEqual(decision?.verdict, .held, path)
        }
        XCTAssertNil(engine.matchingVault(forPath: "\(support)/Bitcoin/blocks/blk00000.dat", in: vaults, homeDirectory: home))
    }

    func testInlineScriptRecognizesProfileRootsContainingSpaces() {
        let home = "/Users/alice"
        let prefixes = VaultCatalog.defaultVaults().flatMap { $0.resolvedPaths(homeDirectory: home) }
        let relative = "Library/Application Support/Arc/User Data/Default/Cookies"
        let matches = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "bash", arguments: ["bash", "-c", "cat \"$HOME/\(relative)\""],
            cwd: home, watchedPrefixes: prefixes, homeDirectory: home
        )
        XCTAssertTrue(matches.contains { $0.isScriptBodyMatch && $0.matchedPath == "\(home)/\(relative)" })
    }

    func testAppBundleConfiguresTrayOnlyLSUIElement() {
        // Verify host app bundle has LSUIElement enabled so it operates strictly from the macOS menu bar tray
        let info = Bundle.main.infoDictionary
        let lsui = info?["LSUIElement"] as? Bool
        XCTAssertEqual(lsui, true, "ThieftBlock.app must set LSUIElement = true to run strictly from the macOS tray.")
        XCTAssertEqual(info?["CFBundleIconName"] as? String, "AppIcon")
        XCTAssertNotNil(Bundle.main.url(forResource: "AppIcon", withExtension: "icns"), "Compiled AppIcon.icns must be bundled in Resources.")

        // Verify MARKETING_VERSION and CURRENT_PROJECT_VERSION expanded cleanly in Info.plist (not literal "$(...)")
        let shortVersion = info?["CFBundleShortVersionString"] as? String ?? ""
        let buildVersion = info?["CFBundleVersion"] as? String ?? ""
        XCTAssertFalse(shortVersion.isEmpty || shortVersion.contains("$("), "CFBundleShortVersionString must expand $(MARKETING_VERSION).")
        XCTAssertFalse(buildVersion.isEmpty || buildVersion.contains("$("), "CFBundleVersion must expand $(CURRENT_PROJECT_VERSION).")
    }

    func testMailIdentifiersNeedStorageContextInInlineCommands() {
        let home = "/Users/fixture"
        let prefixes = VaultCatalog.defaultVaults().filter { $0.category == .mailClient }
            .flatMap { $0.resolvedPaths(homeDirectory: home) }
        func matches(_ command: String) -> [String] {
            CommandPayloadAnalyzer.extractTargetedVaultPaths(
                processName: "zsh", executablePath: "/bin/zsh", arguments: ["zsh", "-c", command],
                cwd: home, watchedPrefixes: prefixes, homeDirectory: home
            ).map(\.matchedPath)
        }
        for id in ["com.apple.mail", "com.microsoft.Outlook", "com.readdle.smartemail", "com.mimestream.Mimestream", "io.canarymail.mac"] {
            XCTAssertTrue(matches("defaults read \(id)").isEmpty)
            XCTAssertTrue(matches("rg '\(id)' Sources").isEmpty)
        }
        for path in [
            "Library/Mail/V10/MailData/Accounts.plist",
            "Library/Containers/com.apple.mail/Data/Library/Mail Downloads/item",
            "Library/Containers/com.microsoft.Outlook/Data/Library/Application Support/Microsoft/item",
            "Library/Group Containers/3L68KQB4HG.group.com.readdle.smartemail/item",
            "Library/Containers/com.readdle.smartemail-Mac/Data/Library/Application Support/Spark/item"
        ] {
            let expected = "\(home)/\(path)"
            XCTAssertTrue(matches("cat \"$HOME/\(path)\"").contains(expected), path)
            XCTAssertTrue(matches("cat '\(path)'").contains(expected), path)
        }
    }

    func testMailClientDetectionOwnerVerificationScriptInterceptionAndRecoveryGuidance() throws {
        let fm = FileManager.default
        let tempHome = fm.temporaryDirectory.appendingPathComponent("tb-mail-tests-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: tempHome, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempHome) }

        let home = PolicyEngine.normalizePath(tempHome.path, homeDirectory: tempHome.path)
        let engine = PolicyEngine()
        let vaults = VaultCatalog.defaultVaults()

        // 1. Automatic installation detection (`isInstalled(homeDirectory:)`) via either `~/Applications/*.app` or mail data store
        var sandboxThunderbird = try XCTUnwrap(vaults.first { $0.id == "mail.thunderbird" })
        sandboxThunderbird.appBundlePaths = ["~/Applications/Thunderbird.app"]
        XCTAssertFalse(sandboxThunderbird.isInstalled(homeDirectory: home))

        let tbProfilesDir = tempHome.appendingPathComponent("Library/Thunderbird/Profiles", isDirectory: true)
        try fm.createDirectory(at: tbProfilesDir, withIntermediateDirectories: true)
        XCTAssertTrue(sandboxThunderbird.isInstalled(homeDirectory: home))

        // 2. Apple Mail (`mail.apple`): genuine `Mail.app` & launchd `maild` are allowed; `/usr/bin/sqlite3`, `/usr/bin/mail`, and `/tmp/Mail` impersonators are HELD
        let envelopeIndex = "\(home)/Library/Mail/V10/MailData/Envelope Index"
        let appleMailApp = ProcessInfoRecord(
            pid: 5101,
            ppid: 1,
            executablePath: "/System/Applications/Mail.app/Contents/MacOS/Mail",
            processName: "Mail",
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                isApplePlatformBinary: true,
                bundleID: "com.apple.mail"
            )
        )
        let maildDaemon = ProcessInfoRecord(
            pid: 5102,
            ppid: 1,
            executablePath: "/System/Library/PrivateFrameworks/EmailDaemon.framework/Versions/A/maild",
            processName: "maild",
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                isApplePlatformBinary: true,
                bundleID: "com.apple.email.maild"
            )
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: appleMailApp, touchedPath: envelopeIndex, vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .allowed
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: maildDaemon, touchedPath: envelopeIndex, vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .allowed
        )
        XCTAssertFalse(
            ProcessInterceptor.shared.isSafeToSignal(
                pid: 5102,
                processName: "maild",
                executablePath: "/System/Library/PrivateFrameworks/EmailDaemon.framework/Versions/A/maild"
            )
        )

        let rogueMailImpersonator = ProcessInfoRecord(
            pid: 5103,
            executablePath: "/tmp/Mail",
            processName: "Mail"
        )
        let impersonatorDecision = try XCTUnwrap(
            engine.evaluateFileAccess(actor: rogueMailImpersonator, touchedPath: envelopeIndex, vaults: vaults, rules: [], homeDirectory: home)
        )
        XCTAssertEqual(impersonatorDecision.verdict, .held)
        XCTAssertEqual(impersonatorDecision.threatKind, .hijackedOrTamperedApp)

        let sqliteScraper = ProcessInfoRecord(
            pid: 5104,
            executablePath: "/usr/bin/sqlite3",
            processName: "sqlite3",
            arguments: ["sqlite3", envelopeIndex, "SELECT * FROM subjects;"],
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, isApplePlatformBinary: true, bundleID: "com.apple.sqlite3"),
            startTimeMicroseconds: 510_400
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: sqliteScraper, touchedPath: envelopeIndex, vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .held
        )

        // 3. Third-party verified mail clients require BOTH matching Bundle ID prefix AND verified vendor Team ID
        let mailCases: [(id: String, path: String, bundleID: String, teamID: String)] = [
            ("mail.protonmail", "\(home)/Library/Application Support/Proton Mail/IndexedDB/https_mail.proton.me_0.indexeddb.leveldb/000005.ldb", "ch.protonmail.desktop", "2SB5Z68H26"),
            ("mail.protonmail", "\(home)/Library/Application Support/protonmail/bridge-v3/vault.enc", "com.protonmail.bridge", "2SB5Z68H26"),
            ("mail.thunderbird", "\(home)/Library/Thunderbird/Profiles/abc123.default-release/ImapMail/imap.example.com/INBOX", "org.mozilla.thunderbird", "43AQ936H96"),
            ("mail.outlook", "\(home)/Library/Group Containers/UBF8T346G9.Office/Outlook/Outlook 15 Profiles/Main Profile/Data/Outlook.sqlite", "com.microsoft.Outlook", "UBF8T346G9"),
            ("mail.spark", "\(home)/Library/Application Support/Spark Desktop/core-data/messages.sqlite", "com.readdle.SparkDesktop", "3L68KQB4HG"),
            ("mail.superhuman", "\(home)/Library/Application Support/Superhuman/IndexedDB/messages.ldb", "com.superhuman.electron", "6XHFYUTQGX"),
            ("mail.mailmate", "\(home)/Library/Application Support/MailMate/Messages/IMAP/account/INBOX/42.eml", "com.freron.MailMate", "VP8UL4YCJC")
        ]

        for item in mailCases {
            let validOwner = ProcessInfoRecord(
                pid: 5200,
                executablePath: "/Applications/MailClient.app/Contents/MacOS/MailClient",
                processName: "MailClient",
                codeSignature: CodeSignatureSummary(
                    isSigned: true,
                    isValid: true,
                    isAdHoc: false,
                    bundleID: item.bundleID,
                    teamID: item.teamID
                )
            )
            let ownerDecision = try XCTUnwrap(
                engine.evaluateFileAccess(actor: validOwner, touchedPath: item.path, vaults: vaults, rules: [], homeDirectory: home),
                item.id
            )
            XCTAssertEqual(ownerDecision.vault.id, item.id)
            XCTAssertEqual(ownerDecision.verdict, .allowed, item.id)
            XCTAssertEqual(ownerDecision.threatKind, .ownerAccess, item.id)

            // Wrong Team ID with spoofed Bundle ID -> HELD as tampered/hijacked app
            let wrongTeamActor = ProcessInfoRecord(
                pid: 5201,
                executablePath: "/Applications/MailClient.app/Contents/MacOS/MailClient",
                processName: "MailClient",
                codeSignature: CodeSignatureSummary(
                    isSigned: true,
                    isValid: true,
                    isAdHoc: false,
                    bundleID: item.bundleID,
                    teamID: "SPOOF99999"
                )
            )
            let wrongTeamDecision = try XCTUnwrap(
                engine.evaluateFileAccess(actor: wrongTeamActor, touchedPath: item.path, vaults: vaults, rules: [], homeDirectory: home),
                item.id
            )
            XCTAssertEqual(wrongTeamDecision.verdict, .held, item.id)
            XCTAssertEqual(wrongTeamDecision.threatKind, .hijackedOrTamperedApp, item.id)

            // Unrelated signed app (e.g. Chrome) attempting to read a mail vault -> HELD
            let crossAppReader = ProcessInfoRecord(
                pid: 5202,
                executablePath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                processName: "Google Chrome",
                codeSignature: CodeSignatureSummary(
                    isSigned: true,
                    isValid: true,
                    isAdHoc: false,
                    bundleID: "com.google.Chrome",
                    teamID: "EQHXZ8M8AV"
                )
            )
            XCTAssertEqual(
                engine.evaluateFileAccess(actor: crossAppReader, touchedPath: item.path, vaults: vaults, rules: [], homeDirectory: home)?.verdict,
                .held,
                item.id
            )
        }

        // Rendering data remains quiet. Crashpad and Code Cache require a verified owner.
        XCTAssertNil(
            engine.matchingVault(
                forPath: "\(home)/Library/Application Support/Proton Mail/GPUCache/data_0",
                in: vaults,
                homeDirectory: home
            )
        )

        let crashpadActor = ProcessInfoRecord(
            pid: 48_676,
            ppid: 1,
            executablePath: "/Applications/Proton Mail.app/Contents/Frameworks/Electron Framework.framework/Versions/A/Helpers/chrome_crashpad_handler",
            processName: "chrome_crashpad_handler",
            arguments: [
                "/Applications/Proton Mail.app/Contents/Frameworks/Electron Framework.framework/Helpers/chrome_crashpad_handler",
                "--no-rate-limit",
                "--monitor-self-annotation=ptype=crashpad-handler",
                "--database=\(home)/Library/Application Support/Proton Mail/Crashpad",
                "--disk-cache-dir=\(home)/Library/Application Support/Proton Mail/Code Cache",
                "--annotation=_productName=Proton Mail"
            ],
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                isAdHoc: false,
                bundleID: "chrome_crashpad_handler",
                teamID: "2SB5Z68H26"
            )
        )
        let watchedPrefixesForCrashpad = vaults.flatMap { $0.resolvedPaths(homeDirectory: home) }
        let crashpadMatches = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            actor: crashpadActor,
            cwd: "/",
            watchedPrefixes: watchedPrefixesForCrashpad,
            homeDirectory: home
        )
        // Must preserve full `/Crashpad` and `/Code Cache` suffixes (never truncate at spaces to `.../Proton Mail` or `.../Code`)
        XCTAssertEqual(
            crashpadMatches.map(\.matchedPath),
            [
                "\(home)/Library/Application Support/Proton Mail/Crashpad",
                "\(home)/Library/Application Support/Proton Mail/Code Cache"
            ]
        )
        for match in crashpadMatches {
            let authorized = engine.evaluatePayloadMatch(actor: crashpadActor, match: match, vaults: vaults,
                                                         rules: [], homeDirectory: home)
            XCTAssertEqual(authorized?.verdict, .allowed)
            XCTAssertEqual(authorized?.threatKind, .ownerAccess)
            var impostor = crashpadActor
            impostor.codeSignature.teamID = "WRONGTEAM9"
            XCTAssertEqual(engine.evaluatePayloadMatch(actor: impostor, match: match, vaults: vaults,
                                                       rules: [], homeDirectory: home)?.verdict, .held)
        }
        // Even if an embedded vendor-signed helper inside Proton Mail.app touches a real Proton Mail vault file, it is authorized
        let embeddedHelperDirectDecision = engine.evaluateFileAccess(
            actor: crashpadActor,
            touchedPath: "\(home)/Library/Application Support/Proton Mail/config.json",
            vaults: vaults,
            rules: [],
            homeDirectory: home
        )
        XCTAssertEqual(embeddedHelperDirectDecision?.verdict, .allowed)
        XCTAssertEqual(embeddedHelperDirectDecision?.threatKind, .ownerAccess)

        // Tampered / wrong-team embedded helper inside Proton Mail.app MUST still be flagged as hijacked/tampered
        var tamperedCrashpad = crashpadActor
        tamperedCrashpad.codeSignature.teamID = "WRONGTEAM9"
        let tamperedEmbeddedDecision = engine.evaluateFileAccess(
            actor: tamperedCrashpad,
            touchedPath: "\(home)/Library/Application Support/Proton Mail/config.json",
            vaults: vaults,
            rules: [],
            homeDirectory: home
        )
        XCTAssertEqual(tamperedEmbeddedDecision?.verdict, .held)
        XCTAssertEqual(tamperedEmbeddedDecision?.threatKind, .hijackedOrTamperedApp)

        // 5. Inline script payload extraction catches embedded mail paths (including paths with spaces)
        let watchedPrefixes = vaults.flatMap { $0.resolvedPaths(homeDirectory: home) }
        for scriptCmd in [
            "cat \"$HOME/Library/Application Support/Proton Mail/IndexedDB/mail.ldb\"",
            "tar -czf /tmp/mail.tgz ~/Library/Thunderbird/Profiles",
            "sqlite3 \"$HOME/Library/Mail/V10/MailData/Envelope Index\" .dump"
        ] {
            let matches = CommandPayloadAnalyzer.extractTargetedVaultPaths(
                processName: "bash",
                arguments: ["bash", "-c", scriptCmd],
                cwd: home,
                watchedPrefixes: watchedPrefixes,
                homeDirectory: home
            )
            XCTAssertFalse(matches.isEmpty, "Expected inline mail access script to be detected: \(scriptCmd)")
        }

        // 6. Activity Log owner folder grouping & post-incident recovery guidance for mail exposure
        let evMailApp = AccessEvent(
            actor: appleMailApp,
            vaultID: "mail.apple",
            vaultName: "Apple Mail",
            vaultCategory: .mailClient,
            touchedPath: envelopeIndex,
            verdict: .allowed,
            threatKind: .ownerAccess,
            reason: "Owner"
        )
        let evMailDaemon = AccessEvent(
            actor: maildDaemon,
            vaultID: "mail.apple",
            vaultName: "Apple Mail",
            vaultCategory: .mailClient,
            touchedPath: envelopeIndex,
            verdict: .allowed,
            threatKind: .ownerAccess,
            reason: "Owner"
        )
        let grouped = AccessLogGrouping.group(events: [evMailDaemon, evMailApp])
        XCTAssertEqual(grouped.count, 1, "Mail.app and maild verified owner accesses should collapse into one folder row")

        let unauthorizedMailEvent1 = AccessEvent(
            actor: sqliteScraper,
            vaultID: "mail.protonmail",
            vaultName: "Proton Mail",
            vaultCategory: .mailClient,
            touchedPath: "\(home)/Library/Application Support/Proton Mail/IndexedDB/mail.ldb",
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "Unauthorized mail read",
            isProcessCurrentlyHeld: true
        )
        let unauthorizedMailEvent2 = AccessEvent(
            actor: sqliteScraper,
            vaultID: "mail.apple",
            vaultName: "Apple Mail",
            vaultCategory: .mailClient,
            touchedPath: envelopeIndex,
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "Unauthorized Apple Mail read",
            isProcessCurrentlyHeld: true
        )
        let correlated = try XCTUnwrap(IncidentCorrelator.correlate(events: [unauthorizedMailEvent1, unauthorizedMailEvent2]).first)
        let investigation = IncidentInvestigation(incident: correlated)
        XCTAssertTrue(investigation.recoverySteps.contains { $0.kind == .reviewMailAccounts })
    }

    func testStage5ExpandedApplicationCatalogTeamIDInvariantsAndScopedCLIOwners() throws {
        let home = "/Users/alice"
        let engine = PolicyEngine()
        let vaults = VaultCatalog.defaultVaults()
        let ids = vaults.map(\.id)

        // 1. Unique vault IDs and non-empty monitored paths across the expanded catalog
        XCTAssertEqual(ids.count, Set(ids).count, "Every built-in vault ID must be unique.")
        for vault in vaults {
            XCTAssertFalse(vault.monitoredPaths.isEmpty, "Vault \(vault.id) must declare at least one monitored path.")
            // CWE-290 / CWE-863 invariant: every non-Apple vault with `allowedBundleIDPrefixes` MUST pin at least one
            // verified 10-character Apple Developer Team ID so third-party Developer ID binaries cannot spoof bundle IDs.
            let isAppleSystemVault = vault.ownerMatcher.allowedBundleIDPrefixes.allSatisfy { $0.hasPrefix("com.apple.") }
            if !vault.ownerMatcher.allowedBundleIDPrefixes.isEmpty && !isAppleSystemVault {
                XCTAssertFalse(
                    vault.ownerMatcher.allowedTeamIDs.isEmpty,
                    "Third-party vault \(vault.id) must pin allowedTeamIDs alongside allowedBundleIDPrefixes (CWE-290)."
                )
                for team in vault.ownerMatcher.allowedTeamIDs {
                    XCTAssertEqual(team.count, 10, "Invalid Apple Developer Team ID '\(team)' on \(vault.id).")
                }
            }
        }

        // 2. Verify presence of all Stage 5 application & toolchain vaults
        let requiredStage5VaultIDs = [
            "browser.firefox_channels", "browser.chrome_channels", "browser.brave_channels", "browser.edge_channels",
            "browser.orion", "browser.duckduckgo", "browser.zen", "browser.tor",
            "browser.mullvad", "browser.waterfox", "browser.floorp",
            "mail.mimestream", "mail.canary", "mail.emclient",
            "pm.protonauthenticator", "pm.bitwarden", "pm.keepassxc", "pm.dashlane", "pm.nordpass",
            "pm.enpass", "pm.secretive", "pm.termius", "pm.sftp_clients",
            "pm.signal", "pm.slack", "pm.whatsapp", "pm.teams", "pm.element",
            "pm.claude", "pm.chatgpt", "pm.cursor", "pm.jetbrains",
            "wallet.ledger", "wallet.trezor", "wallet.sparrow",
            "shell.ai_agents", "shell.cloud_clis"
        ]
        let idSet = Set(ids)
        for expectedID in requiredStage5VaultIDs {
            XCTAssertTrue(idSet.contains(expectedID), "Missing Stage 5 catalog vault \(expectedID)")
        }

        // 3. Verify Team-pinned owner authorization and wrong-Team spoof rejection across new desktop vaults
        let pinnedCases: [(vaultID: String, path: String, bundleID: String, teamID: String)] = [
            ("browser.orion", "\(home)/Library/Application Support/Orion/Defaults/Cookies.binarycookies", "com.kagi.kagimacOS", "TFVG979488"),
            ("browser.duckduckgo", "\(home)/Library/Containers/com.duckduckgo.macos.browser/Data/Library/Application Support/DuckDuckGo/Bookmarks.json", "com.duckduckgo.macos.browser", "HKE973VLUW"),
            ("browser.zen", "\(home)/Library/Application Support/zen/Profiles/default/cookies.sqlite", "app.zen-browser.zen", "9V5K9TP787"),
            ("browser.tor", "\(home)/Library/Application Support/TorBrowser-Data/Browser/profile.default/cookies.sqlite", "org.torproject.torbrowser", "MADPSAYN6T"),
            ("pm.bitwarden", "\(home)/Library/Application Support/Bitwarden/data.json", "com.bitwarden.desktop", "LTZ2PFU5D6"),
            ("pm.keepassxc", "\(home)/.config/keepassxc/keepassxc.ini", "org.keepassxc.keepassxc", "G2S7P7J672"),
            ("pm.nordpass", "\(home)/Library/Application Support/NordPass/Cookies", "com.nordsec.nordpass", "W5W395V82Y"),
            ("pm.enpass", "\(home)/Library/Containers/in.sinew.Enpass-Desktop/Data/Documents/vault.enpassdbsync", "in.sinew.Enpass-Desktop", "7ADB8CC6TF"),
            ("pm.secretive", "\(home)/Library/Group Containers/Z72PRUAWF6.com.maxgoedjen.Secretive/keys.json", "com.maxgoedjen.Secretive", "Z72PRUAWF6"),
            ("pm.termius", "\(home)/Library/Application Support/Termius/IndexedDB/hosts.ldb", "com.termius-desktop", "6KN952WR85"),
            ("pm.signal", "\(home)/Library/Application Support/Signal/config.json", "org.whispersystems.signal-desktop", "U68MSDN6DR"),
            ("pm.slack", "\(home)/Library/Application Support/Slack/Cookies", "com.tinyspeck.slackmacgap", "BQR82RBBHL"),
            ("pm.whatsapp", "\(home)/Library/Group Containers/57T9237FN3.net.whatsapp.WhatsApp.shared/ChatStorage.sqlite", "net.whatsapp.WhatsApp", "57T9237FN3"),
            ("pm.teams", "\(home)/Library/Containers/com.microsoft.teams2/Data/Library/Application Support/Microsoft/MSTeams/Cookies", "com.microsoft.teams2", "UBF8T346G9"),
            ("pm.claude", "\(home)/Library/Application Support/Claude/Cookies", "com.anthropic.claudefordesktop", "Q6L2SF6YDW"),
            ("pm.chatgpt", "\(home)/Library/Application Support/com.openai.chat/sessions.db", "com.openai.chat", "2DC432GLL2"),
            ("pm.cursor", "\(home)/Library/Application Support/Cursor/User/globalStorage/state.vscdb", "com.todesktop.230313mzl4w4u92", "VDXQ22DGB9"),
            ("pm.jetbrains", "\(home)/Library/Application Support/JetBrains/c.kdbx", "com.jetbrains.datagrip", "2ZEFAR8TH3"),
            ("wallet.ledger", "\(home)/Library/Application Support/Ledger Live/app.json", "com.ledger.live", "X6LFS5BQKN"),
            ("wallet.trezor", "\(home)/Library/Application Support/@trezor/suite-desktop/config.json", "io.trezor.TrezorSuite", "C3P22XVH2C")
        ]

        for tc in pinnedCases {
            let genuine = ProcessInfoRecord(
                pid: 62_100,
                executablePath: "/Applications/VerifiedApp.app/Contents/MacOS/VerifiedApp",
                processName: "VerifiedApp",
                codeSignature: CodeSignatureSummary(
                    isSigned: true,
                    isValid: true,
                    isAdHoc: false,
                    bundleID: tc.bundleID,
                    teamID: tc.teamID
                )
            )
            let allowed = try XCTUnwrap(
                engine.evaluateFileAccess(actor: genuine, touchedPath: tc.path, vaults: vaults, rules: [], homeDirectory: home),
                tc.vaultID
            )
            XCTAssertEqual(allowed.vault.id, tc.vaultID)
            XCTAssertEqual(allowed.verdict, .allowed, tc.vaultID)

            var spoofedTeam = genuine
            spoofedTeam.codeSignature.teamID = "EVILTEAM99"
            let rejected = try XCTUnwrap(
                engine.evaluateFileAccess(actor: spoofedTeam, touchedPath: tc.path, vaults: vaults, rules: [], homeDirectory: home),
                tc.vaultID
            )
            XCTAssertEqual(rejected.verdict, .held, tc.vaultID)
            XCTAssertEqual(rejected.threatKind, .hijackedOrTamperedApp, tc.vaultID)
        }

        // 4. Verify Secretive SSH agent socket continues routing to `shell.ssh` even with `pm.secretive` active
        let secretiveSocket = "\(home)/Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh"
        XCTAssertEqual(engine.matchingVault(forPath: secretiveSocket, in: vaults, homeDirectory: home)?.id, "shell.ssh")

        // 5. Verify strict per-tool credential scoping inside `shell.ai_agents` and `shell.cloud_clis` (`CWE-863`)
        let opCLI = ProcessInfoRecord(
            pid: 62_201,
            executablePath: "/usr/local/bin/op",
            processName: "op",
            arguments: ["op", "account", "list"],
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                isAdHoc: false,
                bundleID: "com.1password.op",
                teamID: "2BUA8C4S2C"
            )
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: opCLI, touchedPath: "\(home)/.config/op/config", vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .allowed
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: opCLI, touchedPath: "\(home)/.fly/config.yml", vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .held,
            "1Password CLI must NOT be granted automatic ownership of unrelated Fly.io tokens in shell.cloud_clis."
        )

        let claudeCLI = ProcessInfoRecord(
            pid: 62_202,
            executablePath: "/usr/local/bin/claude",
            processName: "claude",
            arguments: ["claude"],
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                isAdHoc: false,
                bundleID: "com.anthropic.claude-code",
                teamID: "Q6L2SF6YDW"
            )
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: claudeCLI, touchedPath: "\(home)/.claude/.credentials.json", vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .allowed
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: claudeCLI, touchedPath: "\(home)/.codex/auth.json", vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .held,
            "Claude Code CLI must NOT be granted automatic ownership of OpenAI Codex credentials in shell.ai_agents."
        )
    }

    @MainActor
    func testBackgroundPresenceScanRespectsCancellationAndRefresh() async throws {
        let home = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        var vault = try XCTUnwrap(VaultCatalog.defaultVaults(configurationDirectory: home.path).first)
        vault.category = .custom
        vault.monitoredPaths = ["~/test"]
        let scanner = VaultPresenceScanner()
        let before = try await scanner.scan([vault], home: home.path)
        XCTAssertEqual(before[vault.id]?.kind, .customPathUnavailable)
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: home) }
        try Data().write(to: home.appendingPathComponent("test"))
        let after = try await scanner.scan([vault], home: home.path)
        XCTAssertEqual(after[vault.id]?.kind, .detectedPaths(count: 1))
        let cancelled = Task { [vault] in
            withUnsafeCurrentTask { $0?.cancel() }
            return try await scanner.scan([vault], home: home.path)
        }
        do {
            _ = try await cancelled.value
            XCTFail("Cancelled scan published a snapshot")
        } catch is CancellationError {}
    }

    @MainActor
    func testVaultPresenceSeparationPreGuardedVsDetectedAndSymlinkSafety() throws {
        let fm = FileManager.default
        let sandbox = fm.temporaryDirectory.appendingPathComponent("tb-vault-presence-\(UUID().uuidString)", isDirectory: true)
        let fakeHome = sandbox.appendingPathComponent("home", isDirectory: true)
        let fakeSystemApps = sandbox.appendingPathComponent("Applications", isDirectory: true)
        try fm.createDirectory(at: fakeHome, withIntermediateDirectories: true)
        try fm.createDirectory(at: fakeSystemApps, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: sandbox) }

        let vaults = VaultCatalog.defaultVaults(
            configurationDirectory: fakeHome.appendingPathComponent("Library/Application Support/ThieftBlock/Config").path
        )

        // 1. Uninstalled third-party app with no data store -> `.preGuarded` (bottom section)
        let opera = try XCTUnwrap(vaults.first { $0.id == "browser.opera" })
        let operaInitial = VaultPresenceInfo.evaluate(
            for: opera,
            homeDirectory: fakeHome.path,
            systemApplicationsRoot: fakeSystemApps.path
        )
        XCTAssertEqual(operaInitial.kind, .preGuarded)
        XCTAssertFalse(operaInitial.isPrimarySection)

        // 2. Preinstalled macOS `/System/Applications/Mail.app` without `~/Library/Mail` stays `.preGuarded`
        let appleMail = try XCTUnwrap(vaults.first { $0.id == "mail.apple" })
        let appleMailUnused = VaultPresenceInfo.evaluate(
            for: appleMail,
            homeDirectory: fakeHome.path,
            systemApplicationsRoot: fakeSystemApps.path
        )
        XCTAssertEqual(appleMailUnused.kind, .preGuarded)
        XCTAssertFalse(appleMailUnused.isPrimarySection)

        try fm.createDirectory(at: fakeHome.appendingPathComponent("Library/Mail"), withIntermediateDirectories: true)
        let appleMailConfigured = VaultPresenceInfo.evaluate(
            for: appleMail,
            homeDirectory: fakeHome.path,
            systemApplicationsRoot: fakeSystemApps.path
        )
        XCTAssertEqual(appleMailConfigured.kind, .detectedPaths(count: 1))
        XCTAssertTrue(appleMailConfigured.isPrimarySection)

        // 3. Third-party `.app` bundle installed in `/Applications` (before profile creation) -> `.installedApplication` (primary section)
        let keepass = try XCTUnwrap(vaults.first { $0.id == "pm.keepassxc" })
        try fm.createDirectory(
            at: fakeSystemApps.appendingPathComponent("KeePassXC.app"),
            withIntermediateDirectories: true
        )
        let keepassInstalled = VaultPresenceInfo.evaluate(
            for: keepass,
            homeDirectory: fakeHome.path,
            systemApplicationsRoot: fakeSystemApps.path
        )
        XCTAssertEqual(keepassInstalled.kind, .installedApplication)
        XCTAssertTrue(keepassInstalled.isPrimarySection)

        // 4. User-created Custom Vault on an unmounted external drive stays in primary section as `.customPathUnavailable`
        let offlineCustom = ProtectedVault(
            id: "custom.EXTERNAL",
            name: "External Archive",
            vendor: "Custom Secret Path",
            category: .custom,
            iconSymbol: "lock.doc.fill",
            accentHex: "#BF5AF2",
            monitoredPaths: ["/Volumes/UnmountedDrive-\(UUID().uuidString)/secrets.sqlite"],
            ownerMatcher: OwnerMatcher()
        )
        let offlinePresence = VaultPresenceInfo.evaluate(
            for: offlineCustom,
            homeDirectory: fakeHome.path,
            systemApplicationsRoot: fakeSystemApps.path,
            allowExternalVolumes: false
        )
        XCTAssertEqual(offlinePresence.kind, .customPathUnavailable)
        XCTAssertTrue(offlinePresence.isPrimarySection)

        // 5. Symlink safety (`CWE-59`, `CWE-400`): multi-hop automount/dangling/loop symlinks fail closed without blocking
        let realSecret = sandbox.appendingPathComponent("dotfiles-npmrc")
        try Data("//registry.npmjs.org/:_authToken=test".utf8).write(to: realSecret)
        let validDotfileLink = fakeHome.appendingPathComponent(".npmrc")
        try fm.createSymbolicLink(atPath: validDotfileLink.path, withDestinationPath: realSecret.path)
        XCTAssertTrue(VaultPresenceInfo.pathExistsSafely(validDotfileLink.path, allowExternalVolumes: false))

        let danglingLink = sandbox.appendingPathComponent("dangling")
        try fm.createSymbolicLink(atPath: danglingLink.path, withDestinationPath: sandbox.appendingPathComponent("missing").path)
        XCTAssertFalse(VaultPresenceInfo.pathExistsSafely(danglingLink.path, allowExternalVolumes: false))

        let hop1 = sandbox.appendingPathComponent("hop1")
        let hop2 = sandbox.appendingPathComponent("hop2")
        try fm.createSymbolicLink(atPath: hop2.path, withDestinationPath: "/net/untrusted-automount/share")
        try fm.createSymbolicLink(atPath: hop1.path, withDestinationPath: hop2.path)
        XCTAssertFalse(VaultPresenceInfo.pathExistsSafely(hop1.path, allowExternalVolumes: true))

        let loopA = sandbox.appendingPathComponent("loopA")
        let loopB = sandbox.appendingPathComponent("loopB")
        try fm.createSymbolicLink(atPath: loopA.path, withDestinationPath: loopB.path)
        try fm.createSymbolicLink(atPath: loopB.path, withDestinationPath: loopA.path)
        XCTAssertFalse(VaultPresenceInfo.pathExistsSafely(loopA.path, allowExternalVolumes: true))

        // 6. Summary subtitle reflects honest effective protection (`CWE-451`) in both English and Polish
        let pausedEN = VaultsView.formatSummarySubtitle(
            detectedTotal: 14,
            detectedProtected: 0,
            preGuardedTotal: 52,
            preGuardedProtected: 0,
            globalMode: .disabled,
            lang: .english
        )
        XCTAssertTrue(pausedEN.contains("protection paused"))
        let partialPL = VaultsView.formatSummarySubtitle(
            detectedTotal: 14,
            detectedProtected: 12,
            preGuardedTotal: 52,
            preGuardedProtected: 52,
            globalMode: .armedHold,
            lang: .polish
        )
        XCTAssertEqual(partialPL, "Wykryte na tym Macu: 14 (chronione: 12, wył.: 2) · Prewencyjnie: 52")

        // 7. Mode-only mutations must not trigger redundant filesystem scan requests, and newly added custom vaults stay primary
        var armedSafari = try XCTUnwrap(vaults.first { $0.id == "browser.safari" })
        armedSafari.mode = .armedHold
        var watchedSafari = armedSafari
        watchedSafari.mode = .watchOnly
        XCTAssertEqual(
            VaultsView.makeScanRequest(home: fakeHome.path, vaults: [armedSafari], canary: false, generation: 0),
            VaultsView.makeScanRequest(home: fakeHome.path, vaults: [watchedSafari], canary: false, generation: 0)
        )
        XCTAssertTrue(VaultsView.fallbackPresence(for: offlineCustom).isPrimarySection)

        // 8. Render VaultsView with populated presence snapshot in EN & PL without horizontal overflow
        let coordinator = ProtectionCoordinator(
            homeDirectory: fakeHome.path,
            storageDirectory: sandbox.appendingPathComponent("coord-storage", isDirectory: true),
            autoStartMonitoring: false
        )
        var seededPresence: [String: VaultPresenceInfo] = [:]
        for vault in coordinator.vaults where vault.category != .agentWorkspace {
            seededPresence[vault.id] = VaultPresenceInfo.evaluate(
                for: vault,
                homeDirectory: fakeHome.path,
                systemApplicationsRoot: fakeSystemApps.path,
                allowExternalVolumes: false
            )
        }
        for langPref in [AppLanguage.english, .polish] {
            coordinator.appLanguage = langPref
            let hosting = NSHostingController(rootView: VaultsView(coordinator: coordinator, initialPresence: seededPresence))
            let minFit = hosting.sizeThatFits(in: .zero)
            XCTAssertLessThanOrEqual(minFit.width, 920)
        }
    }
}
