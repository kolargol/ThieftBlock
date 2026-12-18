import Foundation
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
}
