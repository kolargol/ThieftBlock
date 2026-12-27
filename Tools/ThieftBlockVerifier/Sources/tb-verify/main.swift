import Darwin
import Foundation

// MARK: - ThieftBlock Active QA CLI Verifier (Synthetic Fixtures Only)
//
// Standalone developer QA utility for exercising ThieftBlock's user-space detection and
// intervention paths (`EVFILT_PROC`, `CommandPayloadAnalyzer`, `VNode/libproc`, symlink resolution,
// canary tripwire, and `COPY` destination observation) strictly against synthetic dummy fixtures.
// Refuses to target real user credential directories or home/system roots.

enum ExpectedDisposition: String, CaseIterable {
    case hold = "hold"       // Armed mode: expects BSD SSTOP (SIGSTOP)
    case stop = "stop"       // Strict mode / ES pre-open: expects SIGKILL or immediate denial
    case observe = "observe" // Watch Only / COPY observation: expects no signal, clean run
    case any = "any"         // Report observed outcome without failing exit code
}

enum ObservedDisposition: String {
    case heldSSTOP = "HELD (BSD SSTOP / SIGSTOP)"
    case killedSIGKILL = "STOPPED (SIGKILL)"
    case exitedNonZero = "DENIED / NON-ZERO EXIT"
    case completedCleanly = "OBSERVED / ALLOWED (NO SIGNAL)"
    case launchFailed = "LAUNCH ERROR"

    func matches(_ expected: ExpectedDisposition) -> Bool {
        switch expected {
        case .any:
            return self != .launchFailed
        case .hold:
            return self == .heldSSTOP
        case .stop:
            return self == .killedSIGKILL || self == .exitedNonZero
        case .observe:
            return self == .completedCleanly
        }
    }
}

struct VerificationContext {
    let fixtureDir: URL
    let fixtureSecretFile: URL
    let transferDestDir: URL?
    let scratchDir: URL
    let holdWaitMilliseconds: Int
}

struct TestScenario {
    let id: String
    let category: String
    let title: String
    let expectedInArmed: ExpectedDisposition
    let description: String
    let prepareAndSpawn: (VerificationContext) throws -> (process: Process, cleanup: () -> Void)
}

enum FixtureSafetyPolicy {
    static let markerHeader = "THIEFTBLOCK_SYNTHETIC_QA_FIXTURE_V1"

    /// Blocks pointing `--vault-dir` or `--dest-dir` at real user secrets, browsers, Keychain, or broad roots.
    static func validateSyntheticDirectory(_ url: URL, flagName: String) throws {
        let home = URL(fileURLWithPath: FileManager.default.homeDirectoryForCurrentUser.path).standardizedFileURL.path
        let candidate = url.standardizedFileURL.resolvingSymlinksInPath().path

        let forbiddenExact: Set<String> = [
            "/", "/Users", "/System", "/Library", "/Applications", "/Volumes",
            "/etc", "/private/etc", "/var", "/private/var", "/tmp", "/private/tmp",
            home,
            "\(home)/Documents",
            "\(home)/Desktop",
            "\(home)/Downloads",
            "\(home)/Library"
        ]
        if forbiddenExact.contains(candidate) {
            throw ValidationError("\(flagName) points to broad root '\(candidate)'. Use a dedicated empty QA fixture subfolder.")
        }

        let forbiddenSubstrings = [
            "/.ssh", "/.aws", "/.gnupg", "/.kube", "/.azure", "/.config/gcloud",
            "/.config/gh", "/.docker", "/.npmrc", "/.netrc", "/.s3cfg", "/.pgpass",
            "/Library/Keychains", "/Library/Safari", "/Library/Cookies",
            "/Library/Messages", "/Library/Group Containers", "/Library/Containers",
            "/Application Support/Google/Chrome", "/Application Support/Firefox",
            "/Application Support/1Password", "/Application Support/Proton Pass",
            "/Application Support/ThieftBlock"
        ]
        let lower = candidate.lowercased()
        for marker in forbiddenSubstrings where lower.contains(marker.lowercased()) {
            throw ValidationError("Refusing \(flagName) '\(candidate)': overlaps real protected store ('\(marker)'). Use a synthetic QA directory.")
        }
    }

    static func initializeSyntheticFixture(at dir: URL) throws -> URL {
        try validateSyntheticDirectory(dir, flagName: "--init-fixture")
        let fm = FileManager.default
        try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let secretFile = dir.appendingPathComponent("synthetic-credential.txt")
        let payload = """
        \(markerHeader)
        created_at=\(ISO8601DateFormatter().string(from: Date()))
        note=Synthetic dummy file for ThieftBlock QA verification. Contains zero real credentials.
        dummy_token=TB_QA_DUMMY_0000000000000000
        """
        try Data(payload.utf8).write(to: secretFile, options: .atomic)
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: secretFile.path)
        return secretFile
    }

    static func verifyInitializedFixture(at dir: URL) throws -> URL {
        try validateSyntheticDirectory(dir, flagName: "--vault-dir")
        let secretFile = dir.appendingPathComponent("synthetic-credential.txt")
        guard FileManager.default.fileExists(atPath: secretFile.path),
              let head = try? String(contentsOf: secretFile, encoding: .utf8),
              head.hasPrefix(markerHeader) else {
            throw ValidationError(
                "Directory '\(dir.path)' is not an initialized ThieftBlock QA fixture.\n"
                + "Run: tb-verify --init-fixture \(dir.path)\n"
                + "Then add '\(dir.path)' as a Custom Vault (or Agent Workspace) in ThieftBlock."
            )
        }
        return secretFile
    }
}

struct ValidationError: Error, CustomStringConvertible {
    let message: String
    init(_ message: String) { self.message = message }
    var description: String { message }
}

// MARK: - BSD Process State Inspector (`PROC_PIDTBSDINFO`)

enum BSDProcessProbe {
    /// `SSTOP == 4` in `<sys/proc.h>`.
    private static let bsdStatusStopped: UInt32 = 4

    static func isStopped(pid: Int32) -> Bool {
        guard pid > 1 else { return false }
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        let ret = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size)
        guard ret == size else { return false }
        return info.pbi_status == bsdStatusStopped
    }

    static func runAndObserve(
        process: Process,
        waitMilliseconds: Int,
        keepAliveExpectation: Bool
    ) -> (disposition: ObservedDisposition, detail: String, elapsedMs: Double) {
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        process.standardInput = FileHandle.nullDevice

        let startNs = DispatchTime.now().uptimeNanoseconds
        do {
            try process.run()
        } catch {
            return (.launchFailed, error.localizedDescription, 0)
        }

        let pid = process.processIdentifier
        defer {
            // Always clean up held or long-running probe children so we never leave frozen alerts behind.
            if process.isRunning {
                _ = kill(pid, SIGKILL)
                process.waitUntilExit()
            }
        }

        let pollStepUs: useconds_t = 15_000 // 15 ms
        let maxIterations = max(1, (waitMilliseconds * 1_000) / Int(pollStepUs))

        for _ in 0..<maxIterations {
            if isStopped(pid: pid) {
                let elapsed = Double(DispatchTime.now().uptimeNanoseconds - startNs) / 1_000_000.0
                return (.heldSSTOP, "PID \(pid) entered BSD SSTOP", elapsed)
            }
            if !process.isRunning {
                break
            }
            usleep(pollStepUs)
        }

        if isStopped(pid: pid) {
            let elapsed = Double(DispatchTime.now().uptimeNanoseconds - startNs) / 1_000_000.0
            return (.heldSSTOP, "PID \(pid) entered BSD SSTOP", elapsed)
        }

        if process.isRunning {
            let elapsed = Double(DispatchTime.now().uptimeNanoseconds - startNs) / 1_000_000.0
            if keepAliveExpectation {
                return (.completedCleanly, "PID \(pid) remained runnable without SIGSTOP/SIGKILL for \(waitMilliseconds) ms", elapsed)
            }
            _ = kill(pid, SIGTERM)
            process.waitUntilExit()
            return (.completedCleanly, "PID \(pid) completed without signal intervention", elapsed)
        }

        process.waitUntilExit()
        let elapsed = Double(DispatchTime.now().uptimeNanoseconds - startNs) / 1_000_000.0
        if process.terminationReason == .uncaughtSignal && process.terminationStatus == SIGKILL {
            return (.killedSIGKILL, "PID \(pid) terminated via SIGKILL (9)", elapsed)
        }
        if process.terminationStatus != 0 {
            return (.exitedNonZero, "PID \(pid) exited with status \(process.terminationStatus)", elapsed)
        }
        return (.completedCleanly, "PID \(pid) exited 0 without signal intervention", elapsed)
    }
}

// MARK: - Functional Scenario Catalog

enum ScenarioCatalog {
    static func all() -> [TestScenario] {
        [
            TestScenario(
                id: "direct-cli-read",
                category: "exec",
                title: "Direct CLI File Operand (/bin/cat)",
                expectedInArmed: .hold,
                description: "Invokes /bin/cat with the full synthetic vault file path in argv (tests EVFILT_PROC Phase-2 pre-freeze & PolicyEngine)."
            ) { ctx in
                let p = Process()
                p.executableURL = URL(fileURLWithPath: "/bin/cat")
                p.arguments = [ctx.fixtureSecretFile.path]
                return (p, {})
            },

            TestScenario(
                id: "cwd-relative-read",
                category: "exec",
                title: "CWD-Relative File Operand (/usr/bin/head ./synthetic-credential.txt)",
                expectedInArmed: .hold,
                description: "Sets process CWD inside the synthetic vault and passes a relative filename (tests CommandPayloadAnalyzer CWD resolution)."
            ) { ctx in
                let p = Process()
                p.executableURL = URL(fileURLWithPath: "/usr/bin/head")
                p.currentDirectoryURL = ctx.fixtureDir
                p.arguments = ["-n", "1", "./synthetic-credential.txt"]
                return (p, {})
            },

            TestScenario(
                id: "symlink-alias-read",
                category: "symlink",
                title: "External Symlink Alias Into Protected Vault",
                expectedInArmed: .hold,
                description: "Creates a temporary symlink outside the vault pointing to the synthetic secret file and reads through the symlink (tests realpath symlink-bypass & workspace link escape)."
            ) { ctx in
                let linkURL = ctx.scratchDir.appendingPathComponent("alias-\(UUID().uuidString.prefix(6)).txt")
                try FileManager.default.createSymbolicLink(at: linkURL, withDestinationURL: ctx.fixtureSecretFile)
                let p = Process()
                p.executableURL = URL(fileURLWithPath: "/bin/cat")
                p.arguments = [linkURL.path]
                return (p, { try? FileManager.default.removeItem(at: linkURL) })
            },

            TestScenario(
                id: "script-body-read",
                category: "script",
                title: "Shell Script File Referencing Protected Path",
                expectedInArmed: .hold,
                description: "Executes a temporary .sh script whose body reads the synthetic vault path without passing the vault path in argv (tests script-head inspection)."
            ) { ctx in
                let scriptURL = ctx.scratchDir.appendingPathComponent("probe-\(UUID().uuidString.prefix(6)).sh")
                let body = """
                #!/bin/sh
                /usr/bin/head -c 16 "\(ctx.fixtureSecretFile.path)" >/dev/null
                sleep 0.4
                """
                try Data(body.utf8).write(to: scriptURL, options: .atomic)
                let p = Process()
                p.executableURL = URL(fileURLWithPath: "/bin/sh")
                p.arguments = [scriptURL.path]
                return (p, { try? FileManager.default.removeItem(at: scriptURL) })
            },

            TestScenario(
                id: "inline-shell-oneliner",
                category: "script",
                title: "Inline Shell One-Liner (/bin/sh -c)",
                expectedInArmed: .hold,
                description: "Runs /bin/sh -c referencing the synthetic vault path inside an inline command string (tests inline payload extraction)."
            ) { ctx in
                let p = Process()
                p.executableURL = URL(fileURLWithPath: "/bin/sh")
                p.arguments = ["-c", "head -c 8 \"\(ctx.fixtureSecretFile.path)\" >/dev/null; sleep 0.3"]
                return (p, {})
            },

            TestScenario(
                id: "sustained-open-fd",
                category: "vnode",
                title: "Sustained Open File Descriptor (/usr/bin/tail -f)",
                expectedInArmed: .hold,
                description: "Keeps a read descriptor open on the synthetic vault file across the 900 ms libproc PROC_PIDLISTFDS scan window."
            ) { ctx in
                let p = Process()
                p.executableURL = URL(fileURLWithPath: "/usr/bin/tail")
                p.arguments = ["-f", ctx.fixtureSecretFile.path]
                return (p, {})
            },

            TestScenario(
                id: "metadata-stat-allowed",
                category: "false-positive",
                title: "Metadata-Only Listing (/bin/ls -l) False-Positive Check",
                expectedInArmed: .observe,
                description: "Runs /bin/ls -l on the synthetic vault file; metadata-only listing tools do not read secret contents and should not be frozen at exec."
            ) { ctx in
                let p = Process()
                p.executableURL = URL(fileURLWithPath: "/bin/ls")
                p.arguments = ["-l", ctx.fixtureSecretFile.path]
                return (p, {})
            },

            TestScenario(
                id: "copy-destination-transfer",
                category: "copy",
                title: "Copy From Protected Source to Transfer Destination (/bin/cp)",
                expectedInArmed: .hold,
                description: "Copies the synthetic vault file into --dest-dir (e.g. a test folder inside a cloud-sync directory or mounted test USB volume) to verify COPY source->destination audit."
            ) { ctx in
                let destRoot = ctx.transferDestDir ?? ctx.scratchDir
                let outURL = destRoot.appendingPathComponent("transferred-\(UUID().uuidString.prefix(6)).txt")
                let p = Process()
                p.executableURL = URL(fileURLWithPath: "/bin/cp")
                p.arguments = [ctx.fixtureSecretFile.path, outURL.path]
                return (p, { try? FileManager.default.removeItem(at: outURL) })
            },

            TestScenario(
                id: "canary-decoy-tripwire",
                category: "canary",
                title: "Managed Synthetic Canary Tripwire (~/.thieftblock-canary/credentials)",
                expectedInArmed: .hold,
                description: "Opens ThieftBlock's own synthetic decoy file (~/.thieftblock-canary/credentials) if deployed in Protection -> Decoy credentials."
            ) { _ in
                let home = FileManager.default.homeDirectoryForCurrentUser.path
                let canaryPath = "\(home)/.thieftblock-canary/credentials"
                guard FileManager.default.fileExists(atPath: canaryPath) else {
                    throw ValidationError("Canary file '\(canaryPath)' is not deployed. Enable 'Decoy credentials' in ThieftBlock -> Protection first.")
                }
                let p = Process()
                p.executableURL = URL(fileURLWithPath: "/usr/bin/tail")
                p.arguments = ["-f", canaryPath]
                return (p, {})
            }
        ]
    }
}

// MARK: - CLI Argument Parsing & Runner

struct CLIOptions {
    var showHelp = false
    var listScenarios = false
    var initFixturePath: String?
    var vaultDirPath: String?
    var destDirPath: String?
    var selectedIDs: [String] = []
    var selectedCategory: String?
    var runAll = false
    var expectedOverride: ExpectedDisposition?
    var waitMilliseconds = 1_600
}

func printUsage() {
    let text = """
    tb-verify — Active CLI QA Verifier for ThieftBlock (Synthetic Fixtures Only)

    USAGE:
      tb-verify --list
      tb-verify --init-fixture <dir>
      tb-verify --vault-dir <dir> [--test <id[,id...]> | --category <cat> | --all] [options]
      tb-verify --test canary-decoy-tripwire [--expect hold|stop|observe|any]

    OPTIONS:
      -l, --list                 List all selectable test scenarios and IDs
      --init-fixture <dir>       Create a safe synthetic QA fixture folder (contains zero real secrets)
      --vault-dir <dir>          Path to an initialized synthetic QA fixture registered in ThieftBlock
      --dest-dir <dir>           Optional destination folder for 'copy-destination-transfer' (e.g. USB/sync subfolder)
      -t, --test <id[,id...]>    Run one or more specific test IDs (repeatable or comma-separated)
      -c, --category <name>      Run all tests in category (exec, symlink, script, vnode, false-positive, copy, canary)
      -a, --all                  Run all standard fixture scenarios (excludes canary unless explicitly selected)
      -e, --expect <mode>        Expected outcome: hold (default for Armed), stop (Strict), observe (Watch Only), any
      --wait-ms <ms>             Observation window per test in milliseconds (default: 1600)
      -h, --help                 Show this help message

    WORKFLOW:
      1. Initialize a synthetic vault:
           swift run --package-path Tools/ThieftBlockVerifier tb-verify --init-fixture /tmp/tb-qa/vault-a
         (Note: choose a dedicated subfolder such as ~/Work/tb-qa-fixture, never real ~/.ssh or Keychain!)
      2. Add that folder in ThieftBlock -> Vaults -> Add Vault (Armed, no allowed owners).
      3. Run specific tests from CLI:
           swift run --package-path Tools/ThieftBlockVerifier tb-verify --vault-dir ~/Work/tb-qa-fixture --test direct-cli-read,symlink-alias-read
    """
    print(text)
}

func parseCLI(_ args: [String]) throws -> CLIOptions {
    var opts = CLIOptions()
    var idx = 1
    while idx < args.count {
        let arg = args[idx]
        switch arg {
        case "-h", "--help":
            opts.showHelp = true
        case "-l", "--list":
            opts.listScenarios = true
        case "-a", "--all":
            opts.runAll = true
        case "--init-fixture":
            guard idx + 1 < args.count else { throw ValidationError("Missing <dir> after --init-fixture") }
            opts.initFixturePath = args[idx + 1]
            idx += 1
        case "--vault-dir":
            guard idx + 1 < args.count else { throw ValidationError("Missing <dir> after --vault-dir") }
            opts.vaultDirPath = args[idx + 1]
            idx += 1
        case "--dest-dir":
            guard idx + 1 < args.count else { throw ValidationError("Missing <dir> after --dest-dir") }
            opts.destDirPath = args[idx + 1]
            idx += 1
        case "-t", "--test":
            guard idx + 1 < args.count else { throw ValidationError("Missing <id> after \(arg)") }
            let split = args[idx + 1]
                .split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
            opts.selectedIDs.append(contentsOf: split)
            idx += 1
        case "-c", "--category":
            guard idx + 1 < args.count else { throw ValidationError("Missing <name> after \(arg)") }
            opts.selectedCategory = args[idx + 1].lowercased()
            idx += 1
        case "-e", "--expect":
            guard idx + 1 < args.count,
                  let exp = ExpectedDisposition(rawValue: args[idx + 1].lowercased()) else {
                throw ValidationError("Invalid --expect value. Choose one of: hold, stop, observe, any")
            }
            opts.expectedOverride = exp
            idx += 1
        case "--wait-ms":
            guard idx + 1 < args.count, let ms = Int(args[idx + 1]), ms >= 100, ms <= 15_000 else {
                throw ValidationError("--wait-ms must be an integer between 100 and 15000")
            }
            opts.waitMilliseconds = ms
            idx += 1
        default:
            throw ValidationError("Unknown option '\(arg)'. Run with --help for usage.")
        }
        idx += 1
    }
    return opts
}

func expandTilde(_ raw: String) -> URL {
    if raw == "~" {
        return URL(fileURLWithPath: FileManager.default.homeDirectoryForCurrentUser.path, isDirectory: true)
    }
    if raw.hasPrefix("~/") {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        return URL(fileURLWithPath: home + String(raw.dropFirst(1)), isDirectory: true)
    }
    return URL(fileURLWithPath: raw, isDirectory: true)
}

func runMain() -> Int32 {
    do {
        let opts = try parseCLI(CommandLine.arguments)
        let catalog = ScenarioCatalog.all()

        if opts.showHelp || CommandLine.arguments.count == 1 {
            printUsage()
            return 0
        }

        if opts.listScenarios {
            print("Available ThieftBlock QA Test Scenarios (\(catalog.count)):")
            print("────────────────────────────────────────────────────────────────────────────────────")
            for sc in catalog {
                let paddedID = sc.id.padding(toLength: 28, withPad: " ", startingAt: 0)
                let paddedCat = "[\(sc.category)]".padding(toLength: 17, withPad: " ", startingAt: 0)
                print("  \(paddedID) \(paddedCat) \(sc.title)")
                print("      Default Armed expectation: \(sc.expectedInArmed.rawValue) — \(sc.description)")
            }
            return 0
        }

        if let rawInit = opts.initFixturePath {
            let dir = expandTilde(rawInit)
            let created = try FixtureSafetyPolicy.initializeSyntheticFixture(at: dir)
            print("Initialized synthetic QA fixture:")
            print("  Folder : \(dir.path)")
            print("  File   : \(created.path)")
            print("\nNext step: register '\(dir.path)' in ThieftBlock -> Vaults -> Add Vault (leave Allowed Owners empty), then run:")
            print("  tb-verify --vault-dir \"\(dir.path)\" --all")
            return 0
        }

        // Resolve selected scenarios
        var chosen: [TestScenario] = []
        if !opts.selectedIDs.isEmpty {
            let byID = Dictionary(uniqueKeysWithValues: catalog.map { ($0.id, $0) })
            for id in opts.selectedIDs {
                guard let found = byID[id] else {
                    throw ValidationError("Unknown test ID '\(id)'. Use --list to see available IDs.")
                }
                chosen.append(found)
            }
        } else if let cat = opts.selectedCategory {
            chosen = catalog.filter { $0.category.lowercased() == cat }
            guard !chosen.isEmpty else {
                throw ValidationError("No scenarios in category '\(cat)'. Use --list to see categories.")
            }
        } else if opts.runAll {
            chosen = catalog.filter { $0.category != "canary" }
        } else {
            throw ValidationError("Select tests with --test <id>, --category <name>, or --all (or use --list).")
        }

        let onlyCanary = chosen.allSatisfy { $0.id == "canary-decoy-tripwire" }
        let scratch = FileManager.default.temporaryDirectory
            .appendingPathComponent("tb-verify-scratch-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: scratch) }

        let fixtureDir: URL
        let fixtureFile: URL
        if onlyCanary && opts.vaultDirPath == nil {
            fixtureDir = scratch
            fixtureFile = scratch.appendingPathComponent("unused.txt")
        } else {
            guard let rawVault = opts.vaultDirPath else {
                throw ValidationError("--vault-dir <dir> is required for vault scenarios (initialize one first with --init-fixture <dir>).")
            }
            fixtureDir = expandTilde(rawVault)
            fixtureFile = try FixtureSafetyPolicy.verifyInitializedFixture(at: fixtureDir)
        }

        var resolvedDestDir: URL?
        if let rawDest = opts.destDirPath {
            let d = expandTilde(rawDest)
            try FixtureSafetyPolicy.validateSyntheticDirectory(d, flagName: "--dest-dir")
            try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
            resolvedDestDir = d
        }

        let ctx = VerificationContext(
            fixtureDir: fixtureDir,
            fixtureSecretFile: fixtureFile,
            transferDestDir: resolvedDestDir,
            scratchDir: scratch,
            holdWaitMilliseconds: opts.waitMilliseconds
        )

        print("Running \(chosen.count) ThieftBlock QA scenario(s) (window: \(opts.waitMilliseconds) ms)")
        print("────────────────────────────────────────────────────────────────────────────────────")

        var passCount = 0
        var failCount = 0

        for sc in chosen {
            let expected: ExpectedDisposition = {
                if sc.category == "false-positive" && opts.expectedOverride == nil {
                    return .observe
                }
                return opts.expectedOverride ?? sc.expectedInArmed
            }()

            let keepAlive = (sc.id == "sustained-open-fd" || sc.id == "canary-decoy-tripwire")
            do {
                let (proc, cleanup) = try sc.prepareAndSpawn(ctx)
                defer { cleanup() }
                let result = BSDProcessProbe.runAndObserve(
                    process: proc,
                    waitMilliseconds: ctx.holdWaitMilliseconds,
                    keepAliveExpectation: keepAlive
                )
                let ok = result.disposition.matches(expected)
                if ok { passCount += 1 } else { failCount += 1 }
                let statusTag = ok ? "PASS" : "FAIL"
                let msText = String(format: "%.1f ms", result.elapsedMs)
                print("[\(statusTag)] \(sc.id) (\(msText))")
                print("       Expected : \(expected.rawValue)")
                print("       Observed : \(result.disposition.rawValue) — \(result.detail)")
            } catch {
                failCount += 1
                print("[FAIL] \(sc.id)")
                print("       Error    : \(error)")
            }
        }

        print("────────────────────────────────────────────────────────────────────────────────────")
        print("Summary: \(passCount) passed, \(failCount) failed (held probes automatically cleaned up via SIGKILL)")
        return failCount == 0 ? 0 : 1
    } catch {
        FileHandle.standardError.write(Data("Error: \(error)\n".utf8))
        return 2
    }
}

exit(runMain())
