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
