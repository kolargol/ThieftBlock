import Foundation

public enum VaultCatalog {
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
            // MARK: - Browsers (Safari, Firefox, Chrome)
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
                        "com.apple.WebKit",
                        "com.apple.Passwords",
                        "com.apple.PasswordManager",
                        "com.apple.AuthenticationServices",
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
                        "com.agilebits.onepassword"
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
                        "com.apple.security",
                        "com.apple.secd",
                        "com.apple.authd",
                        "com.apple.AuthenticationServices",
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
                    allowedExecutableNames: ["ssh", "ssh-agent", "gpg-agent", "ssh-add", "ssh-keygen", "ssh-keyscan", "scp", "sftp", "git", "git-remote-ssh"],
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
                ownerMatcher: OwnerMatcher(
                    allowedExecutableNames: ["gpg", "gpg2", "gpg-agent", "gpgconf", "keyboxd", "pinentry-mac"],
                    requireValidCodeSignatureForApps: false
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
                    "~/.gem/credentials",
                    "~/.composer/auth.json",
                    "~/.pgpass",
                    "~/.my.cnf"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedExecutableNames: [
                        "npm", "pnpm", "yarn", "twine", "git", "git-credential-osxkeychain",
                        "docker", "gh", "cargo", "gem", "bundle", "composer",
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
                    "~/.psql_history",
                    "~/.mysql_history",
                    "~/.node_repl_history"
                ],
                ownerMatcher: OwnerMatcher(
                    allowedAppleProcessNames: ["zsh", "bash", "sh"],
                    allowedExecutableNames: ["zsh", "bash", "psql", "mysql"],
                    requireValidCodeSignatureForApps: false
                ),
                mode: .armedHold
            )
        ]
    }
}
