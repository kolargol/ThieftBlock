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
