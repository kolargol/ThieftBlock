import Foundation

public enum VaultCatalog {
    private static func chromiumBrowser(
        id: String, name: String, vendor: String, color: String, profile: String,
        bundleID: String, teamID: String, storageLabel: String
    ) -> ProtectedVault {
        ProtectedVault(
            id: "browser." + id, name: name, vendor: vendor, category: .browser,
            iconSymbol: "globe", accentHex: color,
            monitoredPaths: ["~/Library/Application Support/" + profile],
            appBundlePaths: ["/Applications/\(name).app", "~/Applications/\(name).app"],
            ownerMatcher: OwnerMatcher(allowedBundleIDPrefixes: [bundleID], allowedTeamIDs: [teamID]),
            keychainServiceLabels: [storageLabel]
        )
    }

    public static func defaultVaults(configurationDirectory: String = "~/Library/Application Support/ThieftBlock/Config") -> [ProtectedVault] {
        [
            ProtectedVault(
                id: "pm.thieftblock",
                name: "ThieftBlock",
                vendor: "ThieftBlock",
                category: .passwordManager,
                iconSymbol: "lock.shield.fill",
                accentHex: "#0A84FF",
                monitoredPaths: [configurationDirectory],
                ownerMatcher: OwnerMatcher()
            ),
            // MARK: - Browsers
            ProtectedVault(
                id: "browser.safari",
                name: "Safari",
                vendor: "Apple Inc.",
                category: .browser,
                iconSymbol: "safari.fill",
                accentHex: "#0A84FF",
                monitoredPaths: [
                    "~/Library/Safari",
                    "~/Library/Cookies",
                    "~/Library/Containers/com.apple.Safari/Data/Library/Safari",
                    "~/Library/Containers/com.apple.Safari/Data/Library/Cookies"
                ],
                appBundlePaths: [
                    "/Applications/Safari.app",
                    "/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: [
                        "com.apple.Safari",
                        "com.apple.SafariBookmarksSyncAgent",
                        "com.apple.SafariLaunchAgent",
                        "com.apple.SafariHistoryServiceAgent",
                        "com.apple.SafariNotificationAgent",
                        "com.apple.SafariShared",
                        "com.apple.SafariPlatformSupport",
                        "com.apple.Passwords",
                        "com.apple.PasswordManager",
                        "com.apple.AuthenticationServices",
                        "com.apple.AuthenticationServicesCore",
                        "com.apple.AuthenticationServicesHelper",
                        "com.apple.PasswordBreachAgent",
                        "com.apple.webpushd",
                        "com.apple.guidedbrowsingd",
                        "com.apple.cookied",
                        "com.apple.nsurlsessiond"
                    ],
                    allowedTeamIDs: [],
                    allowedAppleProcessNames: [
                        "Safari",
                        "SafariLaunchAgent",
                        "SafariBookmarksSyncAgent",
                        "SafariHistoryServiceAgent",
                        "SafariNotificationAgent",
                        "AuthenticationServicesAgent",
                        "PasswordBreachAgent",
                        "AutoFillPanelService",
                        "webpushd",
                        "webinspectord",
                        "guidedbrowsingd",
                        "nsurlsessiond",
                        "cookied",
                        "Passwords",
                        "cloudd",
                        "syncdefaultsd",
                        "com.apple.Safari.SafeBrowsing.Service"
                    ],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["Safari", "Safari Forms Autofill"]
            ),
            ProtectedVault(
                id: "browser.firefox",
                name: "Firefox",
                vendor: "Mozilla Corporation",
                category: .browser,
                iconSymbol: "flame.fill",
                accentHex: "#FF7139",
                monitoredPaths: [
                    "~/Library/Application Support/Firefox/Profiles",
                    "~/Library/Application Support/Firefox/profiles.ini"
                ],
                appBundlePaths: [
                    "/Applications/Firefox.app",
                    "~/Applications/Firefox.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: [
                        "org.mozilla.firefox",
                        "org.mozilla.firefoxdeveloperedition",
                        "org.mozilla.nightly",
                        "org.mozilla.plugincontainer",
                        "org.mozilla.crashreporter",
                        "org.mozilla.updater"
                    ],
                    allowedTeamIDs: ["43AQ936H96"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["Firefox"]
            ),
            ProtectedVault(
                id: "browser.firefox_channels",
                name: "Firefox (Developer Edition / Nightly)",
                vendor: "Mozilla Corporation",
                category: .browser,
                iconSymbol: "flame.fill",
                accentHex: "#0060DF",
                monitoredPaths: [
                    "~/Library/Application Support/Firefox Developer Edition",
                    "~/Library/Application Support/Firefox Nightly"
                ],
                appBundlePaths: [
                    "/Applications/Firefox Developer Edition.app",
                    "~/Applications/Firefox Developer Edition.app",
                    "/Applications/Firefox Nightly.app",
                    "~/Applications/Firefox Nightly.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: [
                        "org.mozilla.firefoxdeveloperedition",
                        "org.mozilla.nightly",
                        "org.mozilla.firefox",
                        "org.mozilla.plugincontainer",
                        "org.mozilla.crashreporter",
                        "org.mozilla.updater"
                    ],
                    allowedTeamIDs: ["43AQ936H96"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["Firefox Developer Edition", "Firefox Nightly"]
            ),
            ProtectedVault(
                id: "browser.chrome",
                name: "Google Chrome",
                vendor: "Google LLC",
                category: .browser,
                iconSymbol: "globe.americas.fill",
                accentHex: "#34A853",
                monitoredPaths: [
                    "~/Library/Application Support/Google/Chrome"
                ],
                appBundlePaths: [
                    "/Applications/Google Chrome.app",
                    "~/Applications/Google Chrome.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: [
                        "com.google.Chrome",
                        "com.google.GoogleUpdater",
                        "com.google.Keystone"
                    ],
                    allowedTeamIDs: ["EQHXZ8M8AV"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["Chrome Safe Storage", "Chrome"]
            ),
            chromiumBrowser(
                id: "brave", name: "Brave Browser", vendor: "Brave Software", color: "#FB542B",
                profile: "BraveSoftware/Brave-Browser", bundleID: "com.brave.Browser",
                teamID: "KL8N8XSYF4", storageLabel: "Brave Safe Storage"
            ),
            chromiumBrowser(
                id: "edge", name: "Microsoft Edge", vendor: "Microsoft", color: "#0078D4",
                profile: "Microsoft Edge", bundleID: "com.microsoft.edgemac",
                teamID: "UBF8T346G9", storageLabel: "Microsoft Edge Safe Storage"
            ),
            chromiumBrowser(
                id: "arc", name: "Arc", vendor: "The Browser Company", color: "#7655FF",
                profile: "Arc/User Data", bundleID: "company.thebrowser.Browser",
                teamID: "S6N382Y83G", storageLabel: "Arc Safe Storage"
            ),
            chromiumBrowser(
                id: "opera", name: "Opera", vendor: "Opera Software", color: "#FF1B2D",
                profile: "com.operasoftware.Opera", bundleID: "com.operasoftware.Opera",
                teamID: "A2P9LX4JPN", storageLabel: "Opera Safe Storage"
            ),
            chromiumBrowser(
                id: "vivaldi", name: "Vivaldi", vendor: "Vivaldi Technologies", color: "#EF3939",
                profile: "Vivaldi", bundleID: "com.vivaldi.Vivaldi",
                teamID: "4XF3XNRN6Y", storageLabel: "Vivaldi Safe Storage"
            ),
            ProtectedVault(
                id: "browser.chrome_channels",
                name: "Google Chrome (Beta / Dev / Canary)",
                vendor: "Google LLC",
                category: .browser,
                iconSymbol: "globe.americas.fill",
                accentHex: "#FBBC04",
                monitoredPaths: [
                    "~/Library/Application Support/Google/Chrome Beta",
                    "~/Library/Application Support/Google/Chrome Dev",
                    "~/Library/Application Support/Google/Chrome Canary"
                ],
                appBundlePaths: [
                    "/Applications/Google Chrome Beta.app",
                    "~/Applications/Google Chrome Beta.app",
                    "/Applications/Google Chrome Dev.app",
                    "~/Applications/Google Chrome Dev.app",
                    "/Applications/Google Chrome Canary.app",
                    "~/Applications/Google Chrome Canary.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: [
                        "com.google.Chrome",
                        "com.google.GoogleUpdater",
                        "com.google.Keystone"
                    ],
                    allowedTeamIDs: ["EQHXZ8M8AV"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["Chrome Safe Storage"]
            ),
            ProtectedVault(
                id: "browser.brave_channels",
                name: "Brave Browser (Beta / Nightly)",
                vendor: "Brave Software",
                category: .browser,
                iconSymbol: "globe",
                accentHex: "#FF7139",
                monitoredPaths: [
                    "~/Library/Application Support/BraveSoftware/Brave-Browser-Beta",
                    "~/Library/Application Support/BraveSoftware/Brave-Browser-Nightly"
                ],
                appBundlePaths: [
                    "/Applications/Brave Browser Beta.app",
                    "~/Applications/Brave Browser Beta.app",
                    "/Applications/Brave Browser Nightly.app",
                    "~/Applications/Brave Browser Nightly.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: ["com.brave.Browser"],
                    allowedTeamIDs: ["KL8N8XSYF4"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["Brave Safe Storage"]
            ),
            ProtectedVault(
                id: "browser.edge_channels",
                name: "Microsoft Edge (Beta / Dev / Canary)",
                vendor: "Microsoft",
                category: .browser,
                iconSymbol: "globe",
                accentHex: "#0091FF",
                monitoredPaths: [
                    "~/Library/Application Support/Microsoft Edge Beta",
                    "~/Library/Application Support/Microsoft Edge Dev",
                    "~/Library/Application Support/Microsoft Edge Canary"
                ],
                appBundlePaths: [
                    "/Applications/Microsoft Edge Beta.app",
                    "~/Applications/Microsoft Edge Beta.app",
                    "/Applications/Microsoft Edge Dev.app",
                    "~/Applications/Microsoft Edge Dev.app",
                    "/Applications/Microsoft Edge Canary.app",
                    "~/Applications/Microsoft Edge Canary.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: ["com.microsoft.edgemac"],
                    allowedTeamIDs: ["UBF8T346G9"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["Microsoft Edge Safe Storage"]
            ),
            ProtectedVault(
                id: "browser.orion",
                name: "Orion",
                vendor: "Kagi Inc.",
                category: .browser,
                iconSymbol: "globe",
                accentHex: "#6E56CF",
                monitoredPaths: [
                    "~/Library/Application Support/Orion",
                    "~/Library/WebKit/com.kagi.kagimacOS"
                ],
                appBundlePaths: [
                    "/Applications/Orion.app",
                    "~/Applications/Orion.app",
                    "/Applications/Orion RC.app",
                    "~/Applications/Orion RC.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: ["com.kagi.kagimacOS"],
                    allowedTeamIDs: ["TFVG979488"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["Orion", "com.kagi.kagimacOS"]
            ),
            ProtectedVault(
                id: "browser.duckduckgo",
                name: "DuckDuckGo",
                vendor: "Duck Duck Go, Inc.",
                category: .browser,
                iconSymbol: "shield.lefthalf.filled",
                accentHex: "#DE5833",
                monitoredPaths: [
                    "~/Library/Containers/com.duckduckgo.macos.browser/Data/Library/Application Support/DuckDuckGo",
                    "~/Library/Containers/com.duckduckgo.mobile.ios/Data/Library/Application Support/DuckDuckGo",
                    "~/Library/Group Containers/HKE973VLUW.com.duckduckgo.macos.browser",
                    "~/Library/Application Support/DuckDuckGo"
                ],
                appBundlePaths: [
                    "/Applications/DuckDuckGo.app",
                    "~/Applications/DuckDuckGo.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: [
                        "com.duckduckgo.macos.browser",
                        "com.duckduckgo.mobile.ios"
                    ],
                    allowedTeamIDs: ["HKE973VLUW"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["DuckDuckGo", "com.duckduckgo.macos.browser"]
            ),
            ProtectedVault(
                id: "browser.zen",
                name: "Zen Browser",
                vendor: "Zen Browser",
                category: .browser,
                iconSymbol: "globe",
                accentHex: "#F472B6",
                monitoredPaths: [
                    "~/Library/Application Support/zen/Profiles",
                    "~/Library/Application Support/zen/profiles.ini"
                ],
                appBundlePaths: [
                    "/Applications/Zen.app",
                    "~/Applications/Zen.app",
                    "/Applications/Zen Browser.app",
                    "~/Applications/Zen Browser.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: [
                        "app.zen-browser.zen",
                        "org.mozilla.plugincontainer",
                        "org.mozilla.crashreporter",
                        "org.mozilla.updater"
                    ],
                    allowedTeamIDs: ["9V5K9TP787"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["Zen"]
            ),
            ProtectedVault(
                id: "browser.tor",
                name: "Tor Browser",
                vendor: "The Tor Project",
                category: .browser,
                iconSymbol: "network.badge.shield.half.filled",
                accentHex: "#7D4698",
                monitoredPaths: [
                    "~/Library/Application Support/TorBrowser-Data/Browser"
                ],
                appBundlePaths: [
                    "/Applications/Tor Browser.app",
                    "~/Applications/Tor Browser.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: [
                        "org.torproject.torbrowser",
                        "org.mozilla.tor browser",
                        "org.mozilla.plugincontainer",
                        "org.mozilla.updater"
                    ],
                    allowedTeamIDs: ["MADPSAYN6T"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold
            ),
            ProtectedVault(
                id: "browser.mullvad",
                name: "Mullvad Browser",
                vendor: "Mullvad VPN",
                category: .browser,
                iconSymbol: "shield.checkered",
                accentHex: "#294D73",
                monitoredPaths: [
                    "~/Library/Application Support/MullvadBrowser/Profiles",
                    "~/Library/Application Support/MullvadBrowser/profiles.ini"
                ],
                ownerMatcher: OwnerMatcher()
            ),
            ProtectedVault(
                id: "browser.waterfox",
                name: "Waterfox",
                vendor: "Waterfox",
                category: .browser,
                iconSymbol: "globe",
                accentHex: "#00AEEF",
                monitoredPaths: [
                    "~/Library/Application Support/Waterfox/Profiles",
                    "~/Library/Application Support/Waterfox/profiles.ini"
                ],
                ownerMatcher: OwnerMatcher()
            ),
            ProtectedVault(
                id: "browser.floorp",
                name: "Floorp",
                vendor: "Ablaze",
                category: .browser,
                iconSymbol: "globe",
                accentHex: "#00B4D8",
                monitoredPaths: [
                    "~/Library/Application Support/Floorp/Profiles",
                    "~/Library/Application Support/Floorp/profiles.ini"
                ],
                ownerMatcher: OwnerMatcher()
            ),

            // MARK: - Mail Clients
            ProtectedVault(
                id: "mail.apple",
                name: "Apple Mail",
                vendor: "Apple Inc.",
                category: .mailClient,
                iconSymbol: "envelope.fill",
                accentHex: "#0A84FF",
                monitoredPaths: [
                    "~/Library/Mail",
                    "~/Library/Containers/com.apple.mail/Data/Library/Mail Downloads"
                ],
                appBundlePaths: [
                    "/System/Applications/Mail.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: [
                        "com.apple.mail",
                        "com.apple.Mail",
                        "com.apple.maild",
                        "com.apple.email.maild",
                        "com.apple.EmailDaemon",
                        "com.apple.MailServiceAgent",
                        "com.apple.MailCacheDelete",
                        "com.apple.icloudmailagent",
                        "com.apple.recentsd",
                        "com.apple.suggestd",
                        "com.apple.accountsd",
                        "com.apple.cloudd",
                        "com.apple.spotlight"
                    ],
                    allowedAppleProcessNames: [
                        "Mail",
                        "maild",
                        "EmailDaemon",
                        "MailServiceAgent",
                        "com.apple.MailServiceAgent",
                        "MailCacheDelete",
                        "MailQuickLookExtension",
                        "MailShareExtension",
                        "MailStorageManagement",
                        "MailNotificationContentExtension",
                        "icloudmailagent",
                        "recentsd",
                        "suggestd",
                        "accountsd",
                        "cloudd",
                        "CategoriesService",
                        "spotlightknowledged",
                        "corespotlightd"
                    ],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["Mail", "com.apple.mail"]
            ),
            ProtectedVault(
                id: "mail.protonmail",
                name: "Proton Mail",
                vendor: "Proton AG",
                category: .mailClient,
                iconSymbol: "envelope.badge.shield.half.filled",
                accentHex: "#6D4AFF",
                monitoredPaths: [
                    "~/Library/Application Support/Proton Mail",
                    "~/Library/Application Support/protonmail"
                ],
                appBundlePaths: [
                    "/Applications/Proton Mail.app",
                    "~/Applications/Proton Mail.app",
                    "/Applications/Proton Mail Bridge.app",
                    "~/Applications/Proton Mail Bridge.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: [
                        "ch.protonmail.desktop",
                        "com.protonmail.bridge",
                        "ch.protonmail.mail"
                    ],
                    allowedTeamIDs: ["2SB5Z68H26", "6UN54H93QT"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["Proton Mail Safe Storage", "Proton Mail", "Proton Mail Bridge"]
            ),
            ProtectedVault(
                id: "mail.thunderbird",
                name: "Thunderbird",
                vendor: "Mozilla Corporation",
                category: .mailClient,
                iconSymbol: "paperplane.circle.fill",
                accentHex: "#1E88E5",
                monitoredPaths: [
                    "~/Library/Thunderbird/Profiles",
                    "~/Library/Thunderbird/profiles.ini"
                ],
                appBundlePaths: [
                    "/Applications/Thunderbird.app",
                    "~/Applications/Thunderbird.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: [
                        "org.mozilla.thunderbird",
                        "org.mozilla.plugincontainer",
                        "org.mozilla.crashreporter",
                        "org.mozilla.updater"
                    ],
                    allowedTeamIDs: ["43AQ936H96"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["Thunderbird"]
            ),
            ProtectedVault(
                id: "mail.outlook",
                name: "Microsoft Outlook",
                vendor: "Microsoft Corporation",
                category: .mailClient,
                iconSymbol: "tray.full.fill",
                accentHex: "#0078D4",
                monitoredPaths: [
                    "~/Library/Group Containers/UBF8T346G9.Office/Outlook",
                    "~/Library/Containers/com.microsoft.Outlook/Data/Library/Application Support/Microsoft"
                ],
                appBundlePaths: [
                    "/Applications/Microsoft Outlook.app",
                    "~/Applications/Microsoft Outlook.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: [
                        "com.microsoft.Outlook",
                        "com.microsoft.outlook",
                        "com.microsoft.Office365ServiceV2",
                        "com.microsoft.autoupdate",
                        "com.microsoft.autoupdate2"
                    ],
                    allowedTeamIDs: ["UBF8T346G9"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["Microsoft Outlook", "Exchange"]
            ),
            ProtectedVault(
                id: "mail.spark",
                name: "Spark Mail",
                vendor: "Readdle Technologies",
                category: .mailClient,
                iconSymbol: "envelope.open.fill",
                accentHex: "#0066FF",
                monitoredPaths: [
                    "~/Library/Application Support/Spark Desktop",
                    "~/Library/Group Containers/3L68KQB4HG.group.com.readdle.smartemail",
                    "~/Library/Containers/com.readdle.smartemail-Mac/Data/Library/Application Support/Spark"
                ],
                appBundlePaths: [
                    "/Applications/Spark Desktop.app",
                    "~/Applications/Spark Desktop.app",
                    "/Applications/Spark.app",
                    "~/Applications/Spark.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: [
                        "com.readdle.SparkDesktop",
                        "com.readdle.smartemail"
                    ],
                    allowedTeamIDs: ["3L68KQB4HG"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["Spark Desktop Safe Storage", "Spark Desktop", "Spark"]
            ),
            ProtectedVault(
                id: "mail.superhuman",
                name: "Superhuman",
                vendor: "Superhuman Labs",
                category: .mailClient,
                iconSymbol: "envelope.fill",
                accentHex: "#7C5CFF",
                monitoredPaths: [
                    "~/Library/Application Support/Superhuman"
                ],
                appBundlePaths: [
                    "/Applications/Superhuman.app",
                    "~/Applications/Superhuman.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: [
                        "com.superhuman.electron",
                        "com.superhuman.mail"
                    ],
                    allowedTeamIDs: ["6XHFYUTQGX"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["Superhuman Safe Storage", "Superhuman"]
            ),
            ProtectedVault(
                id: "mail.mailmate",
                name: "MailMate",
                vendor: "Freron Software",
                category: .mailClient,
                iconSymbol: "envelope.fill",
                accentHex: "#FF9500",
                monitoredPaths: [
                    "~/Library/Application Support/MailMate"
                ],
                appBundlePaths: [
                    "/Applications/MailMate.app",
                    "~/Applications/MailMate.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: [
                        "com.freron.MailMate"
                    ],
                    allowedTeamIDs: ["VP8UL4YCJC"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["MailMate"]
            ),
            ProtectedVault(
                id: "mail.mimestream",
                name: "Mimestream",
                vendor: "Mimestream, LLC",
                category: .mailClient,
                iconSymbol: "envelope.fill",
                accentHex: "#2563EB",
                monitoredPaths: [
                    "~/Library/Containers/com.mimestream.Mimestream/Data/Library/Application Support/Mimestream",
                    "~/Library/Application Support/Mimestream"
                ],
                ownerMatcher: OwnerMatcher()
            ),
            ProtectedVault(
                id: "mail.canary",
                name: "Canary Mail",
                vendor: "Canary Mail",
                category: .mailClient,
                iconSymbol: "envelope.badge.shield.half.filled",
                accentHex: "#F59E0B",
                monitoredPaths: [
                    "~/Library/Containers/io.canarymail.mac/Data/Library/Application Support/Canary Mail",
                    "~/Library/Containers/io.canarymail.mac.setapp/Data/Library/Application Support/Canary Mail",
                    "~/Library/Application Support/Canary Mail"
                ],
                ownerMatcher: OwnerMatcher()
            ),
            ProtectedVault(
                id: "mail.emclient",
                name: "eM Client",
                vendor: "eM Client Inc.",
                category: .mailClient,
                iconSymbol: "envelope.fill",
                accentHex: "#EF4444",
                monitoredPaths: [
                    "~/Library/Application Support/eM Client"
                ],
                ownerMatcher: OwnerMatcher()
            ),

            // MARK: - Password Managers & macOS Keychain
            ProtectedVault(
                id: "pm.1password",
                name: "1Password",
                vendor: "AgileBits Inc.",
                category: .passwordManager,
                iconSymbol: "key.radiowaves.forward.fill",
                accentHex: "#1A8CFF",
                monitoredPaths: [
                    "~/Library/Group Containers/2BUA8C4S2C.com.1password",
                    "~/Library/Application Support/1Password",
                    "~/Library/Containers/com.1password.1password"
                ],
                appBundlePaths: [
                    "/Applications/1Password.app",
                    "~/Applications/1Password.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: [
                        "com.1password.",
                        "com.agilebits.onepassword",
                        "com.agilebits.onepassword7",
                        "com.agilebits.onepassword-osx"
                    ],
                    allowedTeamIDs: ["2BUA8C4S2C"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["1Password"]
            ),
            ProtectedVault(
                id: "pm.protonpass",
                name: "Proton Pass",
                vendor: "Proton AG",
                category: .passwordManager,
                iconSymbol: "lock.shield.fill",
                accentHex: "#6D4AFF",
                monitoredPaths: [
                    "~/Library/Application Support/Proton Pass",
                    "~/Library/Containers/me.proton.pass.catalyst",
                    "~/Library/Group Containers/2SB5Z68H26.me.proton.pass"
                ],
                appBundlePaths: [
                    "/Applications/Proton Pass.app",
                    "~/Applications/Proton Pass.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: [
                        "me.proton.pass",
                        "ch.protonmail.pass"
                    ],
                    allowedTeamIDs: ["2SB5Z68H26", "6UN54H93QT"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["Proton Pass", "me.proton.pass"]
            ),
            ProtectedVault(
                id: "pm.protonauthenticator",
                name: "Proton Authenticator",
                vendor: "Proton AG",
                category: .passwordManager,
                iconSymbol: "lock.rotation",
                accentHex: "#6D4AFF",
                monitoredPaths: [
                    "~/Library/Containers/me.proton.authenticator/Data/Library/Application Support",
                    "~/Library/Group Containers/2SB5Z68H26.me.proton.authenticator"
                ],
                appBundlePaths: [
                    "/Applications/Proton Authenticator.app",
                    "~/Applications/Proton Authenticator.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: ["me.proton.authenticator"],
                    allowedTeamIDs: ["2SB5Z68H26", "6UN54H93QT"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["Proton Authenticator", "me.proton.authenticator"]
            ),
            ProtectedVault(
                id: "pm.bitwarden",
                name: "Bitwarden",
                vendor: "Bitwarden Inc.",
                category: .passwordManager,
                iconSymbol: "lock.shield.fill",
                accentHex: "#175DDC",
                monitoredPaths: [
                    "~/Library/Application Support/Bitwarden",
                    "~/Library/Containers/com.bitwarden.desktop/Data/Library/Application Support/Bitwarden",
                    "~/Library/Group Containers/LTZ2PFU5D6.com.bitwarden.desktop"
                ],
                appBundlePaths: [
                    "/Applications/Bitwarden.app",
                    "~/Applications/Bitwarden.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: ["com.bitwarden.desktop"],
                    allowedTeamIDs: ["LTZ2PFU5D6"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["Bitwarden Safe Storage", "Bitwarden"]
            ),
            ProtectedVault(
                id: "pm.keepassxc",
                name: "KeePassXC",
                vendor: "KeePassXC Team",
                category: .passwordManager,
                iconSymbol: "key.fill",
                accentHex: "#6CAC4D",
                monitoredPaths: [
                    "~/Library/Application Support/KeePassXC",
                    "~/.config/keepassxc"
                ],
                appBundlePaths: [
                    "/Applications/KeePassXC.app",
                    "~/Applications/KeePassXC.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: ["org.keepassxc.keepassxc"],
                    allowedTeamIDs: ["G2S7P7J672"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["KeePassXC"]
            ),
            ProtectedVault(
                id: "pm.dashlane",
                name: "Dashlane",
                vendor: "Dashlane Inc.",
                category: .passwordManager,
                iconSymbol: "key.viewfinder",
                accentHex: "#0E6476",
                monitoredPaths: [
                    "~/Library/Application Support/Dashlane",
                    "~/Library/Containers/com.dashlane.dashlanephonefinal/Data/Library/Application Support/Dashlane"
                ],
                ownerMatcher: OwnerMatcher(),
                keychainServiceLabels: ["Dashlane Safe Storage", "Dashlane"]
            ),
            ProtectedVault(
                id: "pm.nordpass",
                name: "NordPass",
                vendor: "Nord Security",
                category: .passwordManager,
                iconSymbol: "lock.circle.fill",
                accentHex: "#4687FF",
                monitoredPaths: [
                    "~/Library/Application Support/NordPass"
                ],
                appBundlePaths: [
                    "/Applications/NordPass.app",
                    "~/Applications/NordPass.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: ["com.nordsec.nordpass"],
                    allowedTeamIDs: ["W5W395V82Y"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["NordPass Safe Storage", "NordPass"]
            ),
            ProtectedVault(
                id: "pm.enpass",
                name: "Enpass",
                vendor: "Sinew Software Systems",
                category: .passwordManager,
                iconSymbol: "key.fill",
                accentHex: "#1B6AC9",
                monitoredPaths: [
                    "~/Library/Containers/in.sinew.Enpass-Desktop/Data/Documents",
                    "~/Library/Application Support/Enpass",
                    "~/Documents/Enpass"
                ],
                appBundlePaths: [
                    "/Applications/Enpass.app",
                    "~/Applications/Enpass.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: [
                        "in.sinew.Enpass-Desktop",
                        "in.sinew.Enpass"
                    ],
                    allowedTeamIDs: ["7ADB8CC6TF"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["Enpass"]
            ),
            ProtectedVault(
                id: "pm.secretive",
                name: "Secretive (Secure Enclave SSH)",
                vendor: "Max Goedjen",
                category: .passwordManager,
                iconSymbol: "cpu.fill",
                accentHex: "#38BDF8",
                monitoredPaths: [
                    "~/Library/Containers/com.maxgoedjen.Secretive.Host/Data/Library/Application Support/Secretive",
                    "~/Library/Containers/com.maxgoedjen.Secretive/Data/Library/Application Support/Secretive",
                    "~/Library/Group Containers/Z72PRUAWF6.com.maxgoedjen.Secretive"
                ],
                appBundlePaths: [
                    "/Applications/Secretive.app",
                    "~/Applications/Secretive.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: ["com.maxgoedjen.Secretive"],
                    allowedTeamIDs: ["Z72PRUAWF6"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold
            ),
            ProtectedVault(
                id: "pm.termius",
                name: "Termius",
                vendor: "Termius Corporation",
                category: .passwordManager,
                iconSymbol: "terminal.fill",
                accentHex: "#10B981",
                monitoredPaths: [
                    "~/Library/Application Support/Termius",
                    "~/Library/Containers/com.termius.mac/Data/Library/Application Support/Termius"
                ],
                appBundlePaths: [
                    "/Applications/Termius.app",
                    "~/Applications/Termius.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: [
                        "com.termius-desktop",
                        "com.termius.mac",
                        "com.termius"
                    ],
                    allowedTeamIDs: ["6KN952WR85"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["Termius Safe Storage", "Termius"]
            ),
            ProtectedVault(
                id: "pm.sftp_clients",
                name: "SFTP & FTP Bookmarks (Transmit / Cyberduck / FileZilla)",
                vendor: "File Transfer Clients",
                category: .passwordManager,
                iconSymbol: "externaldrive.connected.to.line.below.fill",
                accentHex: "#F97316",
                monitoredPaths: [
                    "~/Library/Application Support/Transmit",
                    "~/Library/Containers/com.panic.Transmit/Data/Library/Application Support/Transmit",
                    "~/Library/Application Support/Cyberduck",
                    "~/Library/Group Containers/G69SCX94XU.duck/Library/Application Support/duck",
                    "~/.config/filezilla"
                ],
                ownerMatcher: OwnerMatcher()
            ),
            ProtectedVault(
                id: "pm.keychain",
                name: "macOS Keychain",
                vendor: "Apple System Vault",
                category: .passwordManager,
                iconSymbol: "person.badge.key.fill",
                accentHex: "#FFD60A",
                monitoredPaths: [
                    "~/Library/Keychains",
                    "/Library/Keychains"
                ],
                appBundlePaths: [
                    "/System/Applications/Passwords.app",
                    "/System/Library/CoreServices/Applications/Keychain Access.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: [
                        "com.apple.keychainaccess",
                        "com.apple.Passwords",
                        "com.apple.PasswordManager",
                        "com.apple.securityd",
                        "com.apple.SecurityAgent",
                        "com.apple.secd",
                        "com.apple.authd",
                        "com.apple.AuthenticationServices",
                        "com.apple.AuthenticationServicesCore",
                        "com.apple.AuthenticationServicesHelper",
                        "com.apple.LocalAuthentication",
                        "com.apple.ProtectedCloudStorage",
                        "com.apple.akd",
                        "com.apple.accountsd"
                    ],
                    allowedTeamIDs: [],
                    allowedAppleProcessNames: [
                        "secd",
                        "securityd",
                        "authd",
                        "Keychain Access",
                        "Passwords",
                        "SecurityAgent",
                        "LocalAuthenticationRemoteService",
                        "CoreServicesUIAgent",
                        "cloudd",
                        "nsurlsessiond",
                        "trustd",
                        "akd",
                        "accountsd",
                        "KbSync",
                        "AuthenticationServicesAgent",
                        "PasswordBreachAgent",
                        "TrustedPeersHelper",
                        "ProtectedCloudKeySyncing",
                        "Keychain Circle Notification",
                        "pcsstatus",
                        "Safari",
                        "SafariBookmarksSyncAgent"
                    ],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["login.keychain-db", "Chrome Safe Storage"]
            ),
            ProtectedVault(
                id: "pm.applenotes",
                name: "Apple Notes",
                vendor: "Apple Inc.",
                category: .passwordManager,
                iconSymbol: "note.text",
                accentHex: "#FFCC00",
                monitoredPaths: [
                    "~/Library/Group Containers/group.com.apple.notes",
                    "~/Library/Containers/com.apple.Notes/Data/Library/Notes"
                ],
                appBundlePaths: [
                    "/System/Applications/Notes.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: [
                        "com.apple.Notes",
                        "com.apple.notes",
                        "com.apple.accountsd",
                        "com.apple.cloudd"
                    ],
                    allowedAppleProcessNames: [
                        "Notes",
                        "NotesWidgetExtension",
                        "com.apple.Notes.datastore",
                        "accountsd",
                        "cloudd",
                        "bird",
                        "suggestd"
                    ],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold
            ),
            ProtectedVault(
                id: "system.messages",
                name: "macOS Messages & 2FA Codes",
                vendor: "Apple Inc.",
                category: .passwordManager,
                iconSymbol: "message.badge.filled.fill",
                accentHex: "#32D74B",
                monitoredPaths: [
                    "~/Library/Messages"
                ],
                appBundlePaths: [
                    "/System/Applications/Messages.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: [
                        "com.apple.MobileSMS",
                        "com.apple.iChat",
                        "com.apple.imagent",
                        "com.apple.IMDPersistenceAgent",
                        "com.apple.IMTransferAgent",
                        "com.apple.suggestd",
                        "com.apple.sociallayerd"
                    ],
                    allowedAppleProcessNames: [
                        "Messages",
                        "imagent",
                        "IMDPersistenceAgent",
                        "IMTransferAgent",
                        "IMAutomaticHistoryDeletionAgent",
                        "suggestd",
                        "sociallayerd",
                        "cloudd",
                        "identityservicesd"
                    ],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold
            ),

            // MARK: - Messaging sessions
            ProtectedVault(
                id: "pm.telegram", name: "Telegram Desktop", vendor: "Telegram", category: .passwordManager,
                iconSymbol: "paperplane.fill", accentHex: "#229ED9",
                monitoredPaths: [
                    "~/Library/Application Support/Telegram Desktop/tdata",
                    "~/Library/Containers/org.telegram.desktop/Data/Library/Application Support/Telegram Desktop/tdata",
                    "~/Library/Containers/com.tdesktop.Telegram/Data/Library/Application Support/Telegram Desktop/tdata",
                    "~/Library/Group Containers/6N38VWS5BX.ru.keepcoder.Telegram"
                ],
                appBundlePaths: [
                    "/Applications/Telegram Desktop.app", "~/Applications/Telegram Desktop.app",
                    "/Applications/Telegram Lite.app", "~/Applications/Telegram Lite.app",
                    "/Applications/Telegram.app", "~/Applications/Telegram.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: [
                        "org.telegram.desktop",
                        "com.tdesktop.Telegram",
                        "ru.keepcoder.Telegram"
                    ],
                    allowedTeamIDs: ["6N38VWS5BX"]
                )
            ),
            ProtectedVault(
                id: "pm.discord", name: "Discord", vendor: "Discord Inc.", category: .passwordManager,
                iconSymbol: "message.fill", accentHex: "#5865F2",
                monitoredPaths: [
                    "~/Library/Application Support/discord/Local Storage/leveldb",
                    "~/Library/Application Support/discord/Session Storage",
                    "~/Library/Application Support/discord/Local State"
                ],
                appBundlePaths: ["/Applications/Discord.app", "~/Applications/Discord.app"],
                ownerMatcher: OwnerMatcher(allowedBundleIDPrefixes: ["com.hnc.Discord"], allowedTeamIDs: ["53Q6R32WPB"]),
                keychainServiceLabels: ["Discord Safe Storage"]
            ),
            ProtectedVault(
                id: "pm.signal",
                name: "Signal Desktop",
                vendor: "Signal Messenger, LLC",
                category: .passwordManager,
                iconSymbol: "bubble.left.and.exclamationmark.bubble.right.fill",
                accentHex: "#3A76F0",
                monitoredPaths: [
                    "~/Library/Application Support/Signal"
                ],
                appBundlePaths: [
                    "/Applications/Signal.app",
                    "~/Applications/Signal.app",
                    "/Applications/Signal Beta.app",
                    "~/Applications/Signal Beta.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: ["org.whispersystems.signal-desktop"],
                    allowedTeamIDs: ["U68MSDN6DR"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["Signal Safe Storage", "Signal"]
            ),
            ProtectedVault(
                id: "pm.slack",
                name: "Slack",
                vendor: "Slack Technologies, Inc.",
                category: .passwordManager,
                iconSymbol: "number.square.fill",
                accentHex: "#E01E5A",
                monitoredPaths: [
                    "~/Library/Application Support/Slack/Cookies",
                    "~/Library/Application Support/Slack/Local Storage",
                    "~/Library/Application Support/Slack/Session Storage",
                    "~/Library/Application Support/Slack/storage",
                    "~/Library/Containers/com.tinyspeck.slackmacgap/Data/Library/Application Support/Slack/Cookies",
                    "~/Library/Containers/com.tinyspeck.slackmacgap/Data/Library/Application Support/Slack/Local Storage",
                    "~/Library/Containers/com.tinyspeck.slackmacgap/Data/Library/Application Support/Slack/storage"
                ],
                appBundlePaths: [
                    "/Applications/Slack.app",
                    "~/Applications/Slack.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: ["com.tinyspeck.slackmacgap"],
                    allowedTeamIDs: ["BQR82RBBHL"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["Slack Safe Storage", "Slack"]
            ),
            ProtectedVault(
                id: "pm.whatsapp",
                name: "WhatsApp",
                vendor: "WhatsApp Inc.",
                category: .passwordManager,
                iconSymbol: "phone.bubble.fill",
                accentHex: "#25D366",
                monitoredPaths: [
                    "~/Library/Group Containers/group.net.whatsapp.WhatsApp.shared",
                    "~/Library/Group Containers/57T9237FN3.net.whatsapp.WhatsApp.shared",
                    "~/Library/Containers/net.whatsapp.WhatsApp/Data/Library/Application Support/WhatsApp",
                    "~/Library/Containers/desktop.WhatsApp/Data/Library/Application Support/WhatsApp",
                    "~/Library/Application Support/WhatsApp"
                ],
                appBundlePaths: [
                    "/Applications/WhatsApp.app",
                    "~/Applications/WhatsApp.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: [
                        "net.whatsapp.WhatsApp",
                        "desktop.WhatsApp"
                    ],
                    allowedTeamIDs: ["57T9237FN3"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["WhatsApp", "net.whatsapp.WhatsApp"]
            ),
            ProtectedVault(
                id: "pm.teams",
                name: "Microsoft Teams",
                vendor: "Microsoft Corporation",
                category: .passwordManager,
                iconSymbol: "person.3.fill",
                accentHex: "#6264A7",
                monitoredPaths: [
                    "~/Library/Containers/com.microsoft.teams2/Data/Library/Application Support/Microsoft/MSTeams",
                    "~/Library/Group Containers/UBF8T346G9.com.microsoft.teams",
                    "~/Library/Application Support/Microsoft/Teams"
                ],
                appBundlePaths: [
                    "/Applications/Microsoft Teams.app",
                    "~/Applications/Microsoft Teams.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: [
                        "com.microsoft.teams2",
                        "com.microsoft.teams",
                        "com.microsoft.autoupdate"
                    ],
                    allowedTeamIDs: ["UBF8T346G9"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["Microsoft Teams", "Teams Safe Storage"]
            ),
            ProtectedVault(
                id: "pm.element",
                name: "Element (Matrix)",
                vendor: "Element",
                category: .passwordManager,
                iconSymbol: "message.badge.waveform.fill",
                accentHex: "#0DBD8B",
                monitoredPaths: [
                    "~/Library/Application Support/Element"
                ],
                ownerMatcher: OwnerMatcher()
            ),

            // MARK: - AI Desktop & Developer IDE Stores
            ProtectedVault(
                id: "pm.claude",
                name: "Claude Desktop",
                vendor: "Anthropic PBC",
                category: .passwordManager,
                iconSymbol: "sparkles",
                accentHex: "#D97757",
                monitoredPaths: [
                    "~/Library/Application Support/Claude/Cookies",
                    "~/Library/Application Support/Claude/Local Storage",
                    "~/Library/Application Support/Claude/Session Storage",
                    "~/Library/Application Support/Claude/config.json"
                ],
                appBundlePaths: [
                    "/Applications/Claude.app",
                    "~/Applications/Claude.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: ["com.anthropic.claudefordesktop"],
                    allowedTeamIDs: ["Q6L2SF6YDW"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["Claude Safe Storage", "Claude"]
            ),
            ProtectedVault(
                id: "pm.chatgpt",
                name: "ChatGPT",
                vendor: "OpenAI",
                category: .passwordManager,
                iconSymbol: "ellipsis.bubble.fill",
                accentHex: "#10A37F",
                monitoredPaths: [
                    "~/Library/Application Support/com.openai.chat",
                    "~/Library/HTTPStorages/com.openai.chat"
                ],
                appBundlePaths: [
                    "/Applications/ChatGPT.app",
                    "~/Applications/ChatGPT.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: ["com.openai.chat"],
                    allowedTeamIDs: ["2DC432GLL2"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["com.openai.chat", "ChatGPT"]
            ),
            ProtectedVault(
                id: "pm.cursor",
                name: "Cursor IDE Session Store",
                vendor: "Anysphere, Inc.",
                category: .passwordManager,
                iconSymbol: "curlybraces.square.fill",
                accentHex: "#8B5CF6",
                monitoredPaths: [
                    "~/Library/Application Support/Cursor/User/globalStorage/state.vscdb",
                    "~/Library/Application Support/Cursor/Cookies",
                    "~/Library/Application Support/Cursor/Local Storage"
                ],
                appBundlePaths: [
                    "/Applications/Cursor.app",
                    "~/Applications/Cursor.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: [
                        "com.todesktop.230313mzl4w4u92",
                        "com.cursor."
                    ],
                    allowedTeamIDs: ["VDXQ22DGB9"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["Cursor Safe Storage", "Cursor"]
            ),
            ProtectedVault(
                id: "pm.jetbrains",
                name: "JetBrains KeePass & Toolbox Store",
                vendor: "JetBrains s.r.o.",
                category: .passwordManager,
                iconSymbol: "cylinder.split.1x2.fill",
                accentHex: "#FF318C",
                monitoredPaths: [
                    "~/Library/Application Support/JetBrains/c.kdbx",
                    "~/Library/Application Support/JetBrains/Toolbox/.storage.json"
                ],
                appBundlePaths: [
                    "/Applications/DataGrip.app",
                    "~/Applications/DataGrip.app",
                    "/Applications/IntelliJ IDEA.app",
                    "~/Applications/IntelliJ IDEA.app",
                    "/Applications/PyCharm.app",
                    "~/Applications/PyCharm.app",
                    "/Applications/WebStorm.app",
                    "~/Applications/WebStorm.app",
                    "/Applications/GoLand.app",
                    "~/Applications/GoLand.app",
                    "/Applications/JetBrains Toolbox.app",
                    "~/Applications/JetBrains Toolbox.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: ["com.jetbrains."],
                    allowedTeamIDs: ["2ZEFAR8TH3"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["JetBrains"]
            ),

            // MARK: - Wallets (explicit approval until both bundle and signing team are pinned)
            ProtectedVault(
                id: "wallet.bitcoin", name: "Bitcoin Core wallets", vendor: "Bitcoin Core", category: .passwordManager,
                iconSymbol: "bitcoinsign.circle.fill", accentHex: "#F7931A",
                monitoredPaths: [
                    "~/Library/Application Support/Bitcoin/wallets",
                    "~/Library/Application Support/Bitcoin/wallet.dat",
                    "~/Library/Application Support/Bitcoin/wallet.dat-journal",
                    "~/Library/Application Support/Bitcoin/database"
                ],
                ownerMatcher: OwnerMatcher()
            ),
            ProtectedVault(
                id: "wallet.electrum", name: "Electrum wallets", vendor: "Electrum Technologies", category: .passwordManager,
                iconSymbol: "wallet.pass.fill", accentHex: "#2876C4",
                monitoredPaths: ["~/.electrum/wallets"],
                ownerMatcher: OwnerMatcher()
            ),
            ProtectedVault(
                id: "wallet.exodus", name: "Exodus wallet", vendor: "Exodus", category: .passwordManager,
                iconSymbol: "wallet.pass.fill", accentHex: "#7655FF",
                monitoredPaths: [
                    "~/Library/Application Support/Exodus/exodus.wallet",
                    "~/Library/Application Support/Exodus/Backups",
                    "~/Library/Application Support/Exodus/backups"
                ],
                appBundlePaths: [
                    "/Applications/Exodus.app",
                    "~/Applications/Exodus.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: ["com.electron.exodus"],
                    allowedTeamIDs: ["VK5Q293EVL"]
                ),
                keychainServiceLabels: ["Exodus Safe Storage"]
            ),
            ProtectedVault(
                id: "wallet.ledger",
                name: "Ledger Live",
                vendor: "Ledger SAS",
                category: .passwordManager,
                iconSymbol: "wallet.pass.fill",
                accentHex: "#FF5300",
                monitoredPaths: [
                    "~/Library/Application Support/Ledger Live"
                ],
                appBundlePaths: [
                    "/Applications/Ledger Live.app",
                    "~/Applications/Ledger Live.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: ["com.ledger.live"],
                    allowedTeamIDs: ["X6LFS5BQKN"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["Ledger Live Safe Storage", "Ledger Live"]
            ),
            ProtectedVault(
                id: "wallet.trezor",
                name: "Trezor Suite",
                vendor: "SatoshiLabs",
                category: .passwordManager,
                iconSymbol: "lock.laptopcomputer",
                accentHex: "#00854D",
                monitoredPaths: [
                    "~/Library/Application Support/@trezor/suite-desktop"
                ],
                appBundlePaths: [
                    "/Applications/Trezor Suite.app",
                    "~/Applications/Trezor Suite.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: [
                        "io.trezor.TrezorSuite",
                        "com.trezor.suite"
                    ],
                    allowedTeamIDs: ["C3P22XVH2C"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold,
                keychainServiceLabels: ["Trezor Suite Safe Storage", "Trezor Suite"]
            ),
            ProtectedVault(
                id: "wallet.sparrow",
                name: "Sparrow Wallet",
                vendor: "Sparrow Wallet",
                category: .passwordManager,
                iconSymbol: "bitcoinsign.circle.fill",
                accentHex: "#C28B3B",
                monitoredPaths: [
                    "~/.sparrow/wallets"
                ],
                ownerMatcher: OwnerMatcher()
            ),

            // MARK: - Shell & Cloud Credentials
            ProtectedVault(
                id: "shell.ssh",
                name: "SSH Keys (.ssh)",
                vendor: "OpenSSH",
                category: .shellCredential,
                iconSymbol: "key.horizontal.fill",
                accentHex: "#30D158",
                monitoredPaths: [
                    "~/.ssh"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedAppleProcessNames: ["ssh", "ssh-agent", "ssh-add", "ssh-keygen", "ssh-keyscan", "scp", "sftp"],
                    allowedExecutableNames: ["ssh", "ssh-agent", "gpg-agent", "gpgconf", "ssh-add", "ssh-keygen", "ssh-keyscan", "scp", "sftp", "git", "git-remote-ssh"],
                    requireValidCodeSignatureForApps: false
                ),
                mode: .armedHold
            ),
            ProtectedVault(
                id: "shell.aws",
                name: "AWS & S3 Credentials (.aws / .s3cfg)",
                vendor: "Amazon Web Services & S3",
                category: .shellCredential,
                iconSymbol: "cloud.fill",
                accentHex: "#FF9F0A",
                monitoredPaths: [
                    "~/.aws",
                    "~/.s3cfg",
                    "~/.terraform.d/credentials.tfrc.json"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedExecutableNames: ["aws", "terraform", "tofu", "sam"],
                    requireValidCodeSignatureForApps: false
                ),
                mode: .armedHold
            ),
            ProtectedVault(
                id: "shell.azure",
                name: "Azure CLI (.azure)",
                vendor: "Microsoft Azure",
                category: .shellCredential,
                iconSymbol: "icloud.and.arrow.up.fill",
                accentHex: "#0078D4",
                monitoredPaths: [
                    "~/.azure"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedExecutableNames: ["az"],
                    requireValidCodeSignatureForApps: false
                ),
                mode: .armedHold
            ),
            ProtectedVault(
                id: "shell.cloudkube",
                name: "Kubernetes & GCloud (.kube / gcloud)",
                vendor: "Cloud Infrastructure",
                category: .shellCredential,
                iconSymbol: "server.rack",
                accentHex: "#5E5CE6",
                monitoredPaths: [
                    "~/.kube",
                    "~/.config/gcloud"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedExecutableNames: ["kubectl", "helm", "k9s", "gcloud", "gsutil", "bq"],
                    requireValidCodeSignatureForApps: false
                ),
                mode: .armedHold
            ),
            ProtectedVault(
                id: "shell.gnupg",
                name: "GnuPG Keys (.gnupg)",
                vendor: "GnuPG",
                category: .shellCredential,
                iconSymbol: "signature",
                accentHex: "#64D2FF",
                monitoredPaths: [
                    "~/.gnupg"
                ],
                appBundlePaths: [
                    "/Applications/GPG Keychain.app",
                    "~/Applications/GPG Keychain.app"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedBundleIDPrefixes: ["org.gpgtools."],
                    allowedTeamIDs: ["PKV8ZPD836"],
                    allowedExecutableNames: ["gpg", "gpg2", "gpg-agent", "gpgconf", "keyboxd", "pinentry-mac"],
                    requireValidCodeSignatureForApps: true
                ),
                mode: .armedHold
            ),
            ProtectedVault(
                id: "shell.tokens",
                name: "Registry & Git Tokens (.npmrc / .netrc / gh)",
                vendor: "Developer Registries",
                category: .shellCredential,
                iconSymbol: "shippingbox.fill",
                accentHex: "#FF375F",
                monitoredPaths: [
                    "~/.npmrc",
                    "~/.pypirc",
                    "~/.netrc",
                    "~/.git-credentials",
                    "~/.docker/config.json",
                    "~/.config/gh/hosts.yml",
                    "~/.cargo/credentials.toml",
                    "~/.cargo/credentials",
                    "~/.gem/credentials",
                    "~/.composer/auth.json",
                    "~/.pgpass",
                    "~/.my.cnf"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedExecutableNames: [
                        "npm", "pnpm", "yarn", "bun", "twine", "uv",
                        "git", "git-remote-https", "git-remote-http", "git-credential-osxkeychain",
                        "docker", "docker-buildx", "docker-compose", "docker-credential-desktop", "docker-credential-osxkeychain",
                        "gh", "cargo", "gem", "bundle", "composer",
                        "psql", "pg_dump", "pg_restore", "mysql", "mysqldump"
                    ],
                    requireValidCodeSignatureForApps: false
                ),
                mode: .armedHold
            ),
            ProtectedVault(
                id: "shell.ai_agents",
                name: "AI Coding & Model Tokens (Claude Code / Codex / HuggingFace)",
                vendor: "AI Developer Toolchains",
                category: .shellCredential,
                iconSymbol: "cpu",
                accentHex: "#D97757",
                monitoredPaths: [
                    "~/.claude/.credentials.json",
                    "~/.codex/auth.json",
                    "~/.cache/huggingface/token"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedExecutableNames: ["claude", "codex", "huggingface-cli", "hf"],
                    requireValidCodeSignatureForApps: false
                ),
                mode: .armedHold
            ),
            ProtectedVault(
                id: "shell.cloud_clis",
                name: "Cloud & Serverless CLI Tokens (1Password / Fly / Pulumi / Vercel / Supabase / Wrangler / Stripe)",
                vendor: "Cloud Infrastructure",
                category: .shellCredential,
                iconSymbol: "bolt.horizontal.icloud.fill",
                accentHex: "#06B6D4",
                monitoredPaths: [
                    "~/.config/op",
                    "~/.fly/config.yml",
                    "~/.pulumi/credentials.json",
                    "~/.config/stripe",
                    "~/.config/supabase",
                    "~/Library/Application Support/com.vercel.cli/auth.json",
                    "~/Library/Preferences/.wrangler/config/default.toml"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedExecutableNames: [
                        "op", "fly", "flyctl", "pulumi", "stripe", "supabase", "vercel", "wrangler"
                    ],
                    requireValidCodeSignatureForApps: false
                ),
                mode: .armedHold
            ),
            ProtectedVault(
                id: "shell.history",
                name: "Shell Command Histories (.zsh_history / .bash_history)",
                vendor: "Interactive Shells",
                category: .shellCredential,
                iconSymbol: "clock.arrow.circlepath",
                accentHex: "#AC8E68",
                monitoredPaths: [
                    "~/.zsh_history",
                    "~/.zsh_sessions",
                    "~/.bash_history",
                    "~/.bash_sessions",
                    "~/.local/share/fish/fish_history",
                    "~/.psql_history",
                    "~/.mysql_history",
                    "~/.node_repl_history"
                ],
                // Note: PolicyEngine restricts `zsh`/`bash`/`sh`/`fish` (and interactive `node` REPL) ownership on `shell.history`
                // strictly to interactive TTY sessions so non-interactive scripts/builtins remain blocked.
                ownerMatcher: OwnerMatcher(
                    allowedAppleProcessNames: ["zsh", "bash", "sh"],
                    allowedExecutableNames: ["zsh", "bash", "fish", "psql", "mysql", "node"],
                    requireValidCodeSignatureForApps: false
                ),
                mode: .armedHold
            )
        ]
    }
}
