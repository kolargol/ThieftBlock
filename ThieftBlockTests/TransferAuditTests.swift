import Darwin
import Foundation
import XCTest
@testable import ThieftBlock

@MainActor
final class TransferAuditTests: XCTestCase {
    private var tempRoot: URL!
    private var tempHome: URL!
    private var storageDir: URL!
    private var sshDir: URL!
    private var awsDir: URL!
    private var workspaceDir: URL!
    private var dropboxSyncDir: URL!
    private var icloudSyncDir: URL!
    private var usbMountDir: URL!
    private var smbMountDir: URL!
    private var timeMachineDir: URL!

    override func setUpWithError() throws {
        try super.setUpWithError()
        let fm = FileManager.default
        tempRoot = fm.temporaryDirectory.appendingPathComponent("tb-transfer-tests-\(UUID().uuidString)", isDirectory: true)
        tempHome = tempRoot.appendingPathComponent("home", isDirectory: true)
        storageDir = tempRoot.appendingPathComponent("storage", isDirectory: true)
        sshDir = tempHome.appendingPathComponent(".ssh", isDirectory: true)
        awsDir = tempHome.appendingPathComponent(".aws", isDirectory: true)
        workspaceDir = tempHome.appendingPathComponent("Work/repo-alpha", isDirectory: true)
        dropboxSyncDir = tempHome.appendingPathComponent("Library/CloudStorage/Dropbox-Personal", isDirectory: true)
        icloudSyncDir = tempHome.appendingPathComponent("Library/Mobile Documents/com~apple~CloudDocs", isDirectory: true)
        usbMountDir = tempRoot.appendingPathComponent("Volumes/KingstonUSB", isDirectory: true)
        smbMountDir = tempRoot.appendingPathComponent("Volumes/CorpNAS", isDirectory: true)
        timeMachineDir = tempRoot.appendingPathComponent("Volumes/TimeMachineDisk", isDirectory: true)

        for dir in [tempHome!, storageDir!, sshDir!, awsDir!, workspaceDir!, dropboxSyncDir!, icloudSyncDir!, usbMountDir!, smbMountDir!, timeMachineDir!] {
            try fm.createDirectory(at: dir, withIntermediateDirectories: true)
        }
        try Data("SSH PRIVATE KEY\n".utf8).write(to: sshDir.appendingPathComponent("id_ed25519"))
        try Data("[default]\naws_secret_access_key = test\n".utf8).write(to: awsDir.appendingPathComponent("credentials"))
        try Data("# Architecture Spec\n".utf8).write(to: workspaceDir.appendingPathComponent("spec.pdf"))
    }

    override func tearDownWithError() throws {
        LocalizationManager.shared.setPreference(.system)
        if let tempRoot {
            try? FileManager.default.removeItem(at: tempRoot)
        }
        try super.tearDownWithError()
    }

    private func appleSigned(_ bundleID: String) -> CodeSignatureSummary {
        CodeSignatureSummary(
            isSigned: true,
            isValid: true,
            isApplePlatformBinary: true,
            isAdHoc: false,
            bundleID: bundleID,
            cdHash: "apple-\(bundleID)"
        )
    }

    private func vendorSigned(bundleID: String, teamID: String) -> CodeSignatureSummary {
        CodeSignatureSummary(
            isSigned: true,
            isValid: true,
            isApplePlatformBinary: false,
            isAdHoc: false,
            bundleID: bundleID,
            teamID: teamID,
            signingAuthority: "Developer ID Application",
            cdHash: "vendor-\(bundleID)-\(teamID)"
        )
    }

    private func standardSyntheticDestinations(usbUUID: String = "UUID-KINGSTON-001") -> [DetectedTransferDestination] {
        [
            DetectedTransferDestination(
                id: usbUUID,
                rootPath: usbMountDir.path,
                displayName: "KingstonUSB",
                kind: .removableMedia,
                providerOrFilesystem: "EXFAT",
                volumeIdentifier: usbUUID,
                isMounted: true
            ),
            DetectedTransferDestination(
                id: "net:\(smbMountDir.path)",
                rootPath: smbMountDir.path,
                displayName: "CorpNAS",
                kind: .networkShare,
                providerOrFilesystem: "SMBFS (//nas.corp.local/share)",
                volumeIdentifier: nil,
                isMounted: true
            ),
            DetectedTransferDestination(
                id: "sync:\(dropboxSyncDir.path)",
                rootPath: dropboxSyncDir.path,
                displayName: "Dropbox",
                kind: .cloudSyncFolder,
                providerOrFilesystem: "Dropbox",
                volumeIdentifier: nil,
                isMounted: true,
                syncOwnerBundlePrefixes: ["com.getdropbox."]
            ),
            DetectedTransferDestination(
                id: "sync:\(icloudSyncDir.path)",
                rootPath: icloudSyncDir.path,
                displayName: "iCloud Drive",
                kind: .cloudSyncFolder,
                providerOrFilesystem: "iCloud Drive",
                volumeIdentifier: nil,
                isMounted: true,
                syncOwnerBundlePrefixes: ["com.apple.bird", "com.apple.cloudd", "com.apple.FileProvider"]
            ),
            DetectedTransferDestination(
                id: "backup:\(timeMachineDir.path)",
                rootPath: timeMachineDir.path,
                displayName: "TimeMachineDisk",
                kind: .systemBackup,
                providerOrFilesystem: "APFS",
                volumeIdentifier: "UUID-TM-001",
                isMounted: true
            )
        ]
    }

    // MARK: - 1. Explicit Command Transfers Across Removable Drives, Network Shares & Cloud Sync Folders

    func testCommandTransferDetectionAcrossRemovableDrivesNetworkSharesAndSyncFolders() throws {
        // Verify credential stripping in SMB/NFS mount source strings
        XCTAssertEqual(
            TransferDestinationSnapshot.sanitizeMountSource("//zbyszek:SuperSecret123@nas.corp.local/finance"),
            "//nas.corp.local/finance"
        )
        XCTAssertEqual(
            TransferDestinationSnapshot.sanitizeMountSource("smb://admin:pw@files.internal/vault"),
            "smb://files.internal/vault"
        )
        XCTAssertEqual(TransferDestinationSnapshot.sanitizeMountSource("//user:p@ss@host/share"), "//host/share")

        let snap = TransferDestinationSnapshot(
            destinations: standardSyntheticDestinations(),
            approvedDriveIDs: [],
            homeDirectory: tempHome.path
        )
        let sshVault = try XCTUnwrap(VaultCatalog.defaultVaults().first(where: { $0.id == "shell.ssh" }))
        let awsVault = try XCTUnwrap(VaultCatalog.defaultVaults().first(where: { $0.id == "shell.aws" }))
        let sshKey = sshDir.appendingPathComponent("id_ed25519").path
        let awsCreds = awsDir.appendingPathComponent("credentials").path

        // 1) `cp` to removable USB drive
        let cpUSB = ProcessInfoRecord(
            pid: 2101,
            ppid: 2000,
            executablePath: "/bin/cp",
            processName: "cp",
            arguments: ["cp", sshKey, usbMountDir.appendingPathComponent("keys/id_ed25519").path],
            codeSignature: appleSigned("com.apple.cp"),
            startTimeMicroseconds: 210_001
        )
        let usbObs = try XCTUnwrap(TransferAuditEngine.detectCommandTransfer(
            actor: cpUSB,
            sourcePath: sshKey,
            vault: sshVault,
            cwd: tempHome.path,
            snapshot: snap,
            homeDirectory: tempHome.path
        ))
        XCTAssertEqual(usbObs.destinationKind, .removableMedia)
        XCTAssertEqual(usbObs.destinationLabel, "KingstonUSB")
        XCTAssertEqual(usbObs.confidence, .high)
        XCTAssertEqual(usbObs.evidenceBasis, .explicitCommandOperands)
        XCTAssertEqual(usbObs.deliveryState, .commandIntentOnly)
        XCTAssertFalse(usbObs.isApprovedDestination)

        // 2) `tar -czf` archiving SSH directory directly onto mounted SMB network share
        let tarSMB = ProcessInfoRecord(
            pid: 2102,
            ppid: 2000,
            executablePath: "/usr/bin/tar",
            processName: "tar",
            arguments: ["tar", "-czf", smbMountDir.appendingPathComponent("dump/ssh_backup.tgz").path, sshDir.path],
            codeSignature: appleSigned("com.apple.tar"),
            startTimeMicroseconds: 210_002
        )
        let smbObs = try XCTUnwrap(TransferAuditEngine.detectCommandTransfer(
            actor: tarSMB,
            sourcePath: sshDir.path,
            vault: sshVault,
            cwd: tempHome.path,
            snapshot: snap,
            homeDirectory: tempHome.path
        ))
        XCTAssertEqual(smbObs.destinationKind, .networkShare)
        XCTAssertEqual(smbObs.destinationLabel, "CorpNAS")
        XCTAssertEqual(smbObs.confidence, .high)

        // 3) Inline shell redirection into local Dropbox sync folder (must distinguish from confirmed remote upload)
        let shDropbox = ProcessInfoRecord(
            pid: 2103,
            ppid: 2000,
            executablePath: "/bin/zsh",
            processName: "zsh",
            arguments: ["zsh", "-c", "cat \(awsCreds) > \"\(dropboxSyncDir.appendingPathComponent("aws.txt").path)\""],
            codeSignature: appleSigned("com.apple.zsh"),
            startTimeMicroseconds: 210_003
        )
        let syncObs = try XCTUnwrap(TransferAuditEngine.detectCommandTransfer(
            actor: shDropbox,
            sourcePath: awsCreds,
            vault: awsVault,
            cwd: tempHome.path,
            snapshot: snap,
            homeDirectory: tempHome.path
        ))
        XCTAssertEqual(syncObs.destinationKind, .cloudSyncFolder)
        XCTAssertEqual(syncObs.destinationLabel, "Dropbox")
        XCTAssertEqual(syncObs.confidence, .high)
        let enExplanation = syncObs.deliveryState.localizedExplanation(destinationKind: .cloudSyncFolder, lang: .english)
        let plExplanation = syncObs.deliveryState.localizedExplanation(destinationKind: .cloudSyncFolder, lang: .polish)
        XCTAssertTrue(enExplanation.contains("neither local write nor remote upload is confirmed"))
        XCTAssertTrue(plExplanation.contains("nie potwierdzono zapisu ani wysłania w chmurę"))

        let output = usbMountDir.appendingPathComponent("out").path
        for args in [["tar", "-xf", output, sshKey], ["7z", "x", output, sshKey],
                     ["cp", "/tmp/unrelated", output], ["zsh", "-c", "cat \(sshKey); echo ok > \(output)"]] {
            var actor = cpUSB
            actor.processName = args[0]
            actor.arguments = args
            XCTAssertNil(TransferAuditEngine.detectCommandTransfer(
                actor: actor, sourcePath: sshKey, vault: sshVault, cwd: tempHome.path,
                snapshot: snap, homeDirectory: tempHome.path
            ), "\(args)")
        }
    }

    func testDestinationOnlyObservationDoesNotReplaySourcePolicy() async throws {
        let coordinator = ProtectionCoordinator(homeDirectory: tempHome.path, storageDirectory: storageDir, autoStartMonitoring: false)
        coordinator.setTransferDestinationSnapshotForTesting(standardSyntheticDestinations())
        let actor = ProcessInfoRecord(pid: Int32.max, executablePath: "/bin/cp", startTimeMicroseconds: 100)
        let source = sshDir.appendingPathComponent("id_ed25519").path
        let target = usbMountDir.appendingPathComponent("id_ed25519").path
        let detect = coordinator.makeTransferAwareDetectionCallback()
        XCTAssertTrue(detect(actor, source, "open file observed", FileAccessMonitor.transferOnlyLayer,
                             false, nil, false, [target]))
        await Task.yield()
        let event = try XCTUnwrap(coordinator.accessLog.first)
        XCTAssertEqual(event.verdict, .watched)
        XCTAssertNil(event.intervention)
        XCTAssertEqual(event.transferObservation?.confidence, .medium)

        coordinator.trustRules = [TrustRule(executablePath: actor.executablePath, processName: actor.processName,
                                             requireValidSignature: false, vaultID: "shell.ssh",
                                             action: .allow, remainingUses: 1)]
        XCTAssertTrue(detect(actor, source, "open file observed", FileAccessMonitor.transferOnlyLayer,
                             false, nil, false, [usbMountDir.appendingPathComponent("other").path]))
        await Task.yield()
        XCTAssertEqual(coordinator.trustRules.first?.remainingUses, 1)
        XCTAssertEqual(coordinator.accessLog.count, 1)
    }

    // MARK: - 2. Finder Copy Observation (Zero Blocking by Inference) & Local Sync Write vs Remote Upload

    func testFinderCopyIsObservedWithoutBlockingAndDistinguishesLocalSyncWriteFromRemoteUpload() throws {
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempHome.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false
        )
        coordinator.setTransferDestinationSnapshotForTesting(standardSyntheticDestinations())
        let ws = try XCTUnwrap(coordinator.addAgentWorkspace(name: "Repo Alpha", path: workspaceDir.path, mode: .armedHold))
        let specPath = workspaceDir.appendingPathComponent("spec.pdf").path

        let finder = ProcessInfoRecord(
            pid: 480,
            ppid: 1,
            executablePath: "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
            processName: "Finder",
            arguments: ["/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder"],
            codeSignature: appleSigned("com.apple.finder"),
            startTimeMicroseconds: 48_001
        )

        let detect = coordinator.makeTransferAwareDetectionCallback()

        // 1) Finder copies `spec.pdf` to unapproved removable drive (`spec copy.pdf`)
        //    Even though globalMode & workspace mode are `.armedHold`, Finder is an authorized desktop service on workspaces,
        //    and COPY must NEVER block/freeze Finder by FD correlation — it records an observation-only `.watched` transfer event!
        let usbCopyDest = usbMountDir.appendingPathComponent("spec copy.pdf").path
        let allowedToContinue = detect(
            finder,
            specPath,
            "open file observed",
            "VNode/libproc",
            false,
            nil,
            false,
            [usbCopyDest]
        )
        XCTAssertTrue(allowedToContinue, "Observation-only transfer audit must never block without OS authorization")

        // 2) DesktopServicesHelper copies `spec.pdf` into local iCloud Drive sync folder
        let desktopHelper = ProcessInfoRecord(
            pid: 481,
            ppid: 1,
            executablePath: "/System/Library/PrivateFrameworks/DesktopServicesPriv.framework/Versions/A/Resources/DesktopServicesHelper",
            processName: "DesktopServicesHelper",
            arguments: ["DesktopServicesHelper"],
            codeSignature: appleSigned("com.apple.DesktopServicesHelper"),
            startTimeMicroseconds: 48_002
        )
        let icloudDest = icloudSyncDir.appendingPathComponent("spec.pdf").path
        XCTAssertTrue(detect(
            desktopHelper,
            specPath,
            "open file observed",
            "VNode/libproc",
            false,
            nil,
            false,
            [icloudDest]
        ))

        let drain = expectation(description: "MainActor ingests Finder transfer observations")
        Task { @MainActor in drain.fulfill() }
        wait(for: [drain], timeout: 2.0)

        XCTAssertEqual(coordinator.pendingHeldEvents.count, 0, "Finder/DesktopServicesHelper must never be placed on hold")
        let wsTransfers = coordinator.accessLog.filter { $0.vaultID == ws.id && $0.transferObservation != nil }
        XCTAssertEqual(wsTransfers.count, 2)

        let usbEvent = try XCTUnwrap(wsTransfers.first(where: { $0.transferObservation?.destinationKind == .removableMedia }))
        XCTAssertEqual(usbEvent.verdict, .watched)
        XCTAssertEqual(usbEvent.threatKind, .removableOrCloudTransfer)
        XCTAssertNil(usbEvent.intervention)
        XCTAssertFalse(usbEvent.isProcessCurrentlyHeld)
        XCTAssertEqual(usbEvent.transferObservation?.sourcePath, specPath)
        XCTAssertEqual(usbEvent.transferObservation?.destinationPath, usbCopyDest)
        XCTAssertEqual(usbEvent.transferObservation?.confidence, .medium)
        XCTAssertEqual(usbEvent.transferObservation?.evidenceBasis, .matchedOpenDescriptors)
        XCTAssertEqual(usbEvent.transferObservation?.deliveryState, .localRemovableWriteObserved)

        let syncEvent = try XCTUnwrap(wsTransfers.first(where: { $0.transferObservation?.destinationKind == .cloudSyncFolder }))
        XCTAssertEqual(syncEvent.verdict, .watched)
        XCTAssertEqual(syncEvent.transferObservation?.deliveryState, .localSyncFolderWriteUnconfirmedUpload)
        let syncReportEN = syncEvent.formattedForensicReport(lang: .english)
        let syncReportPL = syncEvent.formattedForensicReport(lang: .polish)
        XCTAssertTrue(syncReportEN.contains("neither a write nor a remote upload is confirmed"))
        XCTAssertTrue(syncReportPL.contains("nie potwierdzono zapisu ani wysłania do chmury"))

        // 3) Verified OS pre-open authorization (`isKernelPreOpen == true`) on an unauthorized reader DOES deny cleanly
        let rogueCp = ProcessInfoRecord(
            pid: 9912,
            ppid: 9000,
            executablePath: "/bin/cp",
            processName: "cp",
            arguments: ["cp", sshDir.appendingPathComponent("id_ed25519").path, usbMountDir.appendingPathComponent("id_ed25519").path],
            codeSignature: appleSigned("com.apple.cp"),
            startTimeMicroseconds: 991_002
        )
        let esAllowed = detect(
            rogueCp,
            sshDir.appendingPathComponent("id_ed25519").path,
            "opens",
            "EndpointSecurity",
            true,
            nil,
            false,
            []
        )
        XCTAssertFalse(esAllowed, "Verified OS pre-open authorization should deny unauthorized vault open in Armed mode")
    }

    // MARK: - 3. Normal Sync Daemons & Time Machine Backups Produce Zero False Positives

    func testNormalCloudSyncAndTimeMachineBackupsProduceZeroFalsePositives() throws {
        let snap = TransferDestinationSnapshot(
            destinations: standardSyntheticDestinations(),
            approvedDriveIDs: [],
            homeDirectory: tempHome.path
        )
        let vaults = VaultCatalog.defaultVaults()
        let sshVault = try XCTUnwrap(vaults.first(where: { $0.id == "shell.ssh" }))
        let keychainVault = try XCTUnwrap(vaults.first(where: { $0.id == "pm.keychain" }))
        let sshKey = sshDir.appendingPathComponent("id_ed25519").path
        let keychainDB = tempHome.appendingPathComponent("Library/Keychains/login.keychain-db").path

        // 1) Apple Time Machine `backupd` copying SSH private keys to backup volume
        let backupd = ProcessInfoRecord(
            pid: 310,
            ppid: 1,
            executablePath: "/System/Library/CoreServices/backupd.bundle/Contents/Resources/backupd",
            processName: "backupd",
            arguments: ["backupd"],
            codeSignature: appleSigned("com.apple.backupd"),
            startTimeMicroseconds: 31_001
        )
        XCTAssertNil(TransferAuditEngine.detectOpenDescriptorTransfer(
            actor: backupd,
            sourcePath: sshKey,
            vault: sshVault,
            sourceAccessAuthorized: true,
            writableDestinationPaths: [timeMachineDir.appendingPathComponent("Backups.backupdb/Mac/Latest/id_ed25519").path],
            snapshot: snap,
            homeDirectory: tempHome.path
        ))

        // 2) Apple `bird` (iCloud Drive daemon, `ppid == 1`) accessing Keychain while syncing user files in iCloud Drive
        let bird = ProcessInfoRecord(
            pid: 340,
            ppid: 1,
            executablePath: "/System/Library/PrivateFrameworks/CloudDocsDaemon.framework/Versions/A/Support/bird",
            processName: "bird",
            arguments: ["bird"],
            codeSignature: appleSigned("com.apple.bird"),
            startTimeMicroseconds: 34_001
        )
        XCTAssertNil(TransferAuditEngine.detectOpenDescriptorTransfer(
            actor: bird,
            sourcePath: keychainDB,
            vault: keychainVault,
            sourceAccessAuthorized: true,
            writableDestinationPaths: [icloudSyncDir.appendingPathComponent("Notes/QuarterlyPlan.md").path],
            snapshot: snap,
            homeDirectory: tempHome.path
        ))

        // 3) Third-party Dropbox client (`com.getdropbox.dropbox`) reading its own Keychain auth item while writing synced files
        let dropboxClient = ProcessInfoRecord(
            pid: 1420,
            ppid: 1,
            executablePath: "/Applications/Dropbox.app/Contents/MacOS/Dropbox",
            processName: "Dropbox",
            arguments: ["/Applications/Dropbox.app/Contents/MacOS/Dropbox"],
            codeSignature: vendorSigned(bundleID: "com.getdropbox.dropbox", teamID: "G7HH3F8CAK"),
            startTimeMicroseconds: 142_001
        )
        XCTAssertNil(TransferAuditEngine.detectOpenDescriptorTransfer(
            actor: dropboxClient,
            sourcePath: keychainDB,
            vault: keychainVault,
            sourceAccessAuthorized: true,
            writableDestinationPaths: [dropboxSyncDir.appendingPathComponent("TeamDocs/Roadmap.pdf").path],
            snapshot: snap,
            homeDirectory: tempHome.path
        ))
    }

    // MARK: - 4. Unrelated Simultaneous Writes vs Low-Confidence Unauthorized Concurrent Stealer

    func testUnrelatedSimultaneousWritesAreRejectedWhileRogueConcurrentStealerIsLowConfidence() throws {
        let snap = TransferDestinationSnapshot(
            destinations: standardSyntheticDestinations(),
            approvedDriveIDs: [],
            homeDirectory: tempHome.path
        )
        let vaults = VaultCatalog.defaultVaults()
        let chromeVault = try XCTUnwrap(vaults.first(where: { $0.id == "browser.chrome" }))
        let sshVault = try XCTUnwrap(vaults.first(where: { $0.id == "shell.ssh" }))
        let chromeCookies = tempHome.appendingPathComponent("Library/Application Support/Google/Chrome/Default/Cookies").path
        let sshKey = sshDir.appendingPathComponent("id_ed25519").path

        // 1) Google Chrome holding its own `Cookies` DB open (`sourceAccessAuthorized: true`) while downloading `invoice.pdf` to USB
        let chrome = ProcessInfoRecord(
            pid: 2500,
            ppid: 1,
            executablePath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            processName: "Google Chrome",
            arguments: ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"],
            codeSignature: vendorSigned(bundleID: "com.google.Chrome", teamID: "EQHXZ8M8AV"),
            startTimeMicroseconds: 250_001
        )
        XCTAssertNil(
            TransferAuditEngine.detectOpenDescriptorTransfer(
                actor: chrome,
                sourcePath: chromeCookies,
                vault: chromeVault,
                sourceAccessAuthorized: true,
                writableDestinationPaths: [usbMountDir.appendingPathComponent("Downloads/invoice.pdf.crdownload").path],
                snapshot: snap,
                homeDirectory: tempHome.path
            ),
            "Routine browser download to USB while Cookies DB is open must not trigger a false transfer event"
        )

        // 2) Finder holding a workspace file open while simultaneously writing an unrelated photo to USB
        let wsVault = ProtectedVault(
            id: "workspace.alpha",
            name: "Repo Alpha",
            vendor: "Agent Workspace Boundary",
            category: .agentWorkspace,
            iconSymbol: "folder.badge.gearshape",
            accentHex: "#0A84FF",
            monitoredPaths: [workspaceDir.path],
            ownerMatcher: OwnerMatcher(requireValidCodeSignatureForApps: false),
            mode: .watchOnly
        )
        let finder = ProcessInfoRecord(
            pid: 480,
            ppid: 1,
            executablePath: "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
            processName: "Finder",
            codeSignature: appleSigned("com.apple.finder"),
            startTimeMicroseconds: 48_001
        )
        XCTAssertNil(
            TransferAuditEngine.detectOpenDescriptorTransfer(
                actor: finder,
                sourcePath: workspaceDir.appendingPathComponent("spec.pdf").path,
                vault: wsVault,
                sourceAccessAuthorized: true,
                writableDestinationPaths: [usbMountDir.appendingPathComponent("Photos/IMG_4021.JPG").path],
                snapshot: snap,
                homeDirectory: tempHome.path
            ),
            "Finder copying an unrelated photo while holding a workspace file open must not trigger a false transfer event"
        )

        // 3) Unauthorized rogue binary holding `~/.ssh/id_ed25519` open (`sourceAccessAuthorized: false`) while writing `loot.bin` to USB
        let stealer = ProcessInfoRecord(
            pid: 8812,
            ppid: 8800,
            executablePath: "/tmp/collector",
            processName: "collector",
            arguments: ["/tmp/collector"],
            codeSignature: CodeSignatureSummary(isSigned: false, isValid: false),
            startTimeMicroseconds: 881_002
        )
        let lowConf = try XCTUnwrap(TransferAuditEngine.detectOpenDescriptorTransfer(
            actor: stealer,
            sourcePath: sshKey,
            vault: sshVault,
            sourceAccessAuthorized: false,
            writableDestinationPaths: [usbMountDir.appendingPathComponent("staging/bundle_99.dat").path],
            snapshot: snap,
            homeDirectory: tempHome.path
        ))
        XCTAssertEqual(lowConf.confidence, .low)
        XCTAssertEqual(lowConf.evidenceBasis, .concurrentWriteDescriptor)
        XCTAssertEqual(lowConf.deliveryState, .localRemovableWriteObserved)
    }

    // MARK: - 5. Approved Drives (UUID Pinning, Spoof Resistance, Persistence) & Disconnects

    func testApprovedDrivesUUIDPinningSpoofResistanceAndDisconnectLifecycle() throws {
        let coordinator = ProtectionCoordinator(
            homeDirectory: tempHome.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false
        )
        let initialTargets = standardSyntheticDestinations(usbUUID: "UUID-TRUSTED-BACKUP-01")
        coordinator.setTransferDestinationSnapshotForTesting(initialTargets)
        let ws = try XCTUnwrap(coordinator.addAgentWorkspace(name: "Repo Alpha", path: workspaceDir.path, mode: .watchOnly))
        let specPath = workspaceDir.appendingPathComponent("spec.pdf").path

        // Approve KingstonUSB (`UUID-TRUSTED-BACKUP-01`)
        let usbTarget = try XCTUnwrap(initialTargets.first(where: { $0.kind == .removableMedia }))
        coordinator.approveTransferDrive(usbTarget)
        XCTAssertTrue(coordinator.isTransferDriveApproved(id: "UUID-TRUSTED-BACKUP-01"))

        let finder = ProcessInfoRecord(
            pid: 480,
            ppid: 1,
            executablePath: "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
            processName: "Finder",
            codeSignature: appleSigned("com.apple.finder"),
            startTimeMicroseconds: 48_001
        )
        let detect = coordinator.makeTransferAwareDetectionCallback()
        let trustedDestFile = usbMountDir.appendingPathComponent("spec.pdf").path
        let shareFile = smbMountDir.appendingPathComponent("spec.pdf").path
        for paths in [[trustedDestFile, shareFile], [shareFile, trustedDestFile]] {
            let observation = TransferAuditEngine.detectOpenDescriptorTransfer(
                actor: finder, sourcePath: specPath, vault: ws, sourceAccessAuthorized: true,
                writableDestinationPaths: paths, snapshot: coordinator.transferDestinationSnapshot,
                homeDirectory: tempHome.path
            )
            XCTAssertEqual(observation?.destinationKind, .networkShare)
        }

        // 1) Finder copying to approved drive logs as `.allowed` (`isApprovedDestination == true`)
        XCTAssertTrue(detect(finder, specPath, "open file observed", "VNode/libproc", false, nil, false, [trustedDestFile]))

        let drain1 = expectation(description: "Ingest approved drive copy")
        Task { @MainActor in drain1.fulfill() }
        wait(for: [drain1], timeout: 2.0)

        let approvedEvent = try XCTUnwrap(coordinator.accessLog.first(where: { $0.vaultID == ws.id }))
        XCTAssertEqual(approvedEvent.verdict, .allowed)
        XCTAssertEqual(approvedEvent.transferObservation?.isApprovedDestination, true)
        XCTAssertEqual(
            approvedEvent.transferObservation?.isDestinationCurrentlyConnected(in: coordinator.transferDestinationSnapshot),
            true
        )

        // 2) Simulate drive disconnect (unmount): snapshot no longer contains KingstonUSB
        let afterDisconnect = initialTargets.filter { $0.kind != .removableMedia }
        coordinator.setTransferDestinationSnapshotForTesting(afterDisconnect)
        XCTAssertEqual(
            approvedEvent.transferObservation?.isDestinationCurrentlyConnected(in: coordinator.transferDestinationSnapshot),
            false,
            "Historical event must reflect disconnected state cleanly without blocking disk I/O"
        )
        XCTAssertEqual(approvedEvent.transferObservation?.destinationLabel, "KingstonUSB")
        XCTAssertEqual(approvedEvent.transferObservation?.sourcePath, specPath)

        // 3) Plug in a DIFFERENT USB drive spoofing the same volume label "KingstonUSB" (`UUID-SPOOFED-999`)
        coordinator.setTransferDestinationSnapshotForTesting(standardSyntheticDestinations(usbUUID: "UUID-SPOOFED-999"))
        XCTAssertEqual(approvedEvent.transferObservation?.isDestinationCurrentlyConnected(in: coordinator.transferDestinationSnapshot), false)
        var unidentified = usbTarget
        unidentified.volumeIdentifier = nil
        XCTAssertFalse(coordinator.transferDestinationSnapshot.isApproved(unidentified))
        let spoofedDestFile = trustedDestFile
        XCTAssertTrue(detect(finder, specPath, "open file observed", "VNode/libproc", false, nil, false, [spoofedDestFile]))

        let drain2 = expectation(description: "Ingest spoofed drive copy")
        Task { @MainActor in drain2.fulfill() }
        wait(for: [drain2], timeout: 2.0)

        let spoofedEvent = try XCTUnwrap(coordinator.accessLog.first(where: { $0.transferObservation?.volumeIdentifier == "UUID-SPOOFED-999" }))
        XCTAssertEqual(spoofedEvent.verdict, .watched, "Spoofed volume label with different UUID must NOT inherit approved status")
        XCTAssertEqual(spoofedEvent.transferObservation?.isApprovedDestination, false)
        XCTAssertEqual(spoofedEvent.threatKind, .removableOrCloudTransfer)

        // 4) Reload coordinator and verify approved drive UUID persists in signed configuration
        let reloaded = ProtectionCoordinator(
            homeDirectory: tempHome.path,
            storageDirectory: storageDir,
            autoStartMonitoring: false
        )
        XCTAssertTrue(reloaded.isTransferDriveApproved(id: "UUID-TRUSTED-BACKUP-01"))
        reloaded.revokeApprovedTransferDrive(id: "UUID-TRUSTED-BACKUP-01")
        XCTAssertFalse(reloaded.isTransferDriveApproved(id: "UUID-TRUSTED-BACKUP-01"))
    }

    // MARK: - 6. Live Kernel `FWRITE` Single-Pass Descriptor Filtering & CPU/Memory Throughput Budget

    func testDescriptorTransferPreservesNormalizedHiddenSourcesAndAliases() throws {
        let snapshot = TransferDestinationSnapshot(destinations: standardSyntheticDestinations(), homeDirectory: tempHome.path)
        let vault = try XCTUnwrap(VaultCatalog.defaultVaults().first { $0.id == "shell.ssh" })
        let actor = ProcessInfoRecord(pid: 7777, executablePath: "/bin/cp")
        let destination = usbMountDir.appendingPathComponent("id_ed25519").path
        let key = snapshot.homeDirectory + "/.ssh/id_ed25519"
        for path in [key, "~/.ssh/id_ed25519", "/System/Volumes/Data" + key, key + "/", key + " ",
                     "/private/var/tmp/.ssh/id_ed25519", "/Users/test/.ssh/clé"] {
            let observation = try XCTUnwrap(TransferAuditEngine.detectOpenDescriptorTransfer(
                actor: actor, sourcePath: path, vault: vault, sourceAccessAuthorized: false,
                writableDestinationPaths: [destination], snapshot: snapshot, homeDirectory: tempHome.path
            ))
            XCTAssertEqual(observation.sourcePath, PolicyEngine.normalizePath(path, homeDirectory: tempHome.path))
        }
    }

    func testDirectoryEvidenceComesFromTheOpenDescriptor() throws {
        let dir = Darwin.open(sshDir.path, O_RDONLY | O_DIRECTORY)
        XCTAssertGreaterThanOrEqual(dir, 0)
        defer { if dir >= 0 { Darwin.close(dir) } }
        let file = Darwin.open(sshDir.appendingPathComponent("id_ed25519").path, O_RDONLY)
        XCTAssertGreaterThanOrEqual(file, 0)
        defer { if file >= 0 { Darwin.close(file) } }
        var buffer = ProcessInspector.DescriptorBuffer()
        let paths = ProcessInspector.openDescriptorCandidates(for: getpid(), buffer: &buffer,
            vaultCPrefixes: ProcessInspector.buildWatchedCPrefixes(from: [sshDir.path]), transferDestCPrefixes: [])
        let names = paths.vaultPaths.map(ProcessInspector.fastLastPathComponent)
        XCTAssertTrue(paths.readOnlyDirectoryIndices.contains(try XCTUnwrap(names.firstIndex(of: ".ssh"))))
        XCTAssertFalse(paths.readOnlyDirectoryIndices.contains(try XCTUnwrap(names.firstIndex(of: "id_ed25519"))))
    }

    func testLiveSinglePassFWriteDescriptorScanningAndPerformanceBudget() throws {
        // Open 3 real descriptors in our own process:
        //  - fdSource (`O_RDONLY`): protected SSH file
        //  - fdReadOnlyUSB (`O_RDONLY`): read-only open on USB drive (must NOT match writableTransferPaths!)
        //  - fdWritableUSB (`O_WRONLY | O_CREAT`): writable open on USB drive (MUST match writableTransferPaths!)
        let sourceFile = sshDir.appendingPathComponent("id_ed25519").path
        let readOnlyUSBFile = usbMountDir.appendingPathComponent("readonly_readme.txt").path
        let writableUSBFile = usbMountDir.appendingPathComponent("id_ed25519").path
        try Data("hello\n".utf8).write(to: URL(fileURLWithPath: readOnlyUSBFile))

        let fdSource = Darwin.open(sourceFile, O_RDONLY)
        let writeOnlySource = sshDir.appendingPathComponent("output").path
        let fdOutput = Darwin.open(writeOnlySource, O_WRONLY | O_CREAT, 0o600)
        XCTAssertGreaterThanOrEqual(fdOutput, 0)
        let fdReadOnlyUSB = Darwin.open(readOnlyUSBFile, O_RDONLY)
        let fdWritableUSB = Darwin.open(writableUSBFile, O_WRONLY | O_CREAT | O_TRUNC, 0o600)
        XCTAssertGreaterThanOrEqual(fdSource, 0)
        XCTAssertGreaterThanOrEqual(fdReadOnlyUSB, 0)
        XCTAssertGreaterThanOrEqual(fdWritableUSB, 0)
        defer {
            if fdSource >= 0 { Darwin.close(fdSource) }
            if fdOutput >= 0 { Darwin.close(fdOutput) }
            if fdReadOnlyUSB >= 0 { Darwin.close(fdReadOnlyUSB) }
            if fdWritableUSB >= 0 { Darwin.close(fdWritableUSB) }
        }

        let normSSH = PolicyEngine.normalizePath(sshDir.path, homeDirectory: tempHome.path)
        let vaultCPrefixes = ProcessInspector.buildWatchedCPrefixes(from: [normSSH])
        let snap = TransferDestinationSnapshot(
            destinations: standardSyntheticDestinations(),
            approvedDriveIDs: [],
            homeDirectory: tempHome.path
        )
        // Verify compact C-prefix table stays tiny (no per-subfolder explosion)
        XCTAssertLessThanOrEqual(snap.cPrefixes.count, 8)

        var buffer = ProcessInspector.DescriptorBuffer()
        let scanned = ProcessInspector.openDescriptorCandidates(
            for: getpid(),
            buffer: &buffer,
            vaultCPrefixes: vaultCPrefixes,
            transferDestCPrefixes: snap.cPrefixes
        )

        let normalizedVaultHits = scanned.vaultPaths.map { PolicyEngine.normalizePath($0, homeDirectory: tempHome.path) }
        let normalizedWriteHits = scanned.writableTransferPaths.map {
            TransferAuditEngine.normalizeDestinationPath($0, homeDirectory: tempHome.path)
        }
        let expectedSource = PolicyEngine.normalizePath(sourceFile, homeDirectory: tempHome.path)
        let expectedWritable = TransferAuditEngine.normalizeDestinationPath(writableUSBFile, homeDirectory: tempHome.path)
        let unexpectedReadOnly = TransferAuditEngine.normalizeDestinationPath(readOnlyUSBFile, homeDirectory: tempHome.path)

        XCTAssertTrue(normalizedVaultHits.contains(expectedSource))
        XCTAssertTrue(scanned.vaultPaths.contains { $0.hasSuffix("/.ssh/output") })
        XCTAssertFalse(scanned.readableVaultPaths.contains { $0.hasSuffix("/.ssh/output") })
        XCTAssertTrue(scanned.readableVaultPaths.contains { $0.hasSuffix("/.ssh/id_ed25519") })
        XCTAssertTrue(normalizedWriteHits.contains(expectedWritable))
        XCTAssertFalse(normalizedWriteHits.contains(unexpectedReadOnly), "Read-only FDs on external drives must be filtered out via fi_openflags FWRITE")

        // Measure classification and pairing separately from the live descriptor scan.
        let sshVault = try XCTUnwrap(VaultCatalog.defaultVaults().first(where: { $0.id == "shell.ssh" }))
        let sampleActor = ProcessInfoRecord(
            pid: 7777,
            ppid: 1,
            executablePath: "/bin/cp",
            processName: "cp",
            arguments: ["cp", expectedSource, expectedWritable],
            startTimeMicroseconds: 777_001
        )
        let start = ContinuousClock.now
        var matchedCount = 0
        for _ in 0..<5_000 {
            if TransferAuditEngine.detectOpenDescriptorTransfer(
                actor: sampleActor,
                sourcePath: expectedSource,
                vault: sshVault,
                sourceAccessAuthorized: false,
                writableDestinationPaths: [expectedWritable],
                snapshot: snap,
                homeDirectory: tempHome.path
            ) != nil {
                matchedCount += 1
            }
        }
        let elapsed = start.duration(to: .now)
        XCTAssertEqual(matchedCount, 5_000)
        #if DEBUG
        let maxBudget: Duration = .milliseconds(200)
        #else
        let maxBudget: Duration = .milliseconds(120)
        #endif
        print("5,000 transfer evaluations: \(elapsed) (budget \(maxBudget))")
        XCTAssertLessThan(elapsed, maxBudget, "5,000 transfer evaluations took too long: \(elapsed)")
    }

    // MARK: - 7. Incident Correlation & Schema-3 Redacted Export Safety

    func testStandaloneTransferReviewAndNewActivity() async throws {
        let coordinator = ProtectionCoordinator(homeDirectory: tempHome.path, storageDirectory: storageDir, autoStartMonitoring: false)
        coordinator.setTransferDestinationSnapshotForTesting(standardSyntheticDestinations())
        _ = try XCTUnwrap(coordinator.addAgentWorkspace(name: "Private", path: workspaceDir.path, mode: .armedHold))
        let finder = ProcessInfoRecord(
            pid: 480, ppid: 1, executablePath: "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
            processName: "Finder", codeSignature: appleSigned("com.apple.finder"), startTimeMicroseconds: 48_001
        )
        let detect = coordinator.makeTransferAwareDetectionCallback()
        let source = workspaceDir.appendingPathComponent("spec.pdf").path
        let timeline = ActivityTimeline()
        func page(_ filter: LogFilterKind) async -> ActivityPage {
            let query = ActivityQuery(revision: UInt64(coordinator.accessLog.count), filter: filter, correlateIncidents: false)
            return await timeline.page(for: query, events: coordinator.accessLog, markers: [],
                                       resolved: coordinator.resolvedIncidentEvents)
        }
        XCTAssertTrue(detect(finder, source, "open file observed", "VNode/libproc", false, nil, false,
                             [icloudSyncDir.appendingPathComponent("spec.pdf").path]))
        await Task.yield()
        let event = try XCTUnwrap(coordinator.accessLog.first)
        let transfers = await page(.transfers)
        let single = try XCTUnwrap(transfers.index.incident(for: event.id))
        XCTAssertEqual(single.severity, .elevated)
        XCTAssertFalse(single.signals.contains { $0.kind == .singleVaultRepeat })
        XCTAssertFalse(single.hasNetworkObservation)
        XCTAssertTrue(IncidentInvestigation(incident: single).recoverySteps.contains { $0.kind == .reviewTransferSync })
        var excluded = event
        excluded.transferObservation?.isApprovedDestination = true
        XCTAssertTrue(IncidentCorrelator.correlate(events: [excluded]).isEmpty)
        excluded.transferObservation?.isApprovedDestination = false
        excluded.transferObservation?.confidence = .low
        XCTAssertTrue(IncidentCorrelator.correlate(events: [excluded]).isEmpty)

        coordinator.markIncidentResolved(single)
        let resolved = await page(.resolved)
        XCTAssertEqual(resolved.positions.count, 1)
        let reviewed = IncidentInvestigation(incident: single, resolvedEvents: coordinator.resolvedIncidentEvents)
        let report = IncidentReportExporter(reviewed, lang: .english)
        XCTAssertEqual(report.report.resolutionStatus, "resolved")
        XCTAssertNil(report.report.recommendations)
        XCTAssertTrue(report.text().contains("neither a write nor a remote upload is confirmed"))
        XCTAssertTrue(coordinator.approvedTransferDrives.isEmpty)
        XCTAssertTrue(coordinator.trustRules.isEmpty)

        XCTAssertTrue(detect(finder, source, "open file observed", FileAccessMonitor.transferOnlyLayer, false, nil, false,
                             [smbMountDir.appendingPathComponent("spec.pdf").path]))
        await Task.yield()
        let newActivity = await page(.newActivity)
        let joined = try XCTUnwrap(newActivity.index.incident(for: event.id))
        XCTAssertEqual(joined.id, single.id)
        XCTAssertEqual(newActivity.positions.count, 2)
        let updated = IncidentInvestigation(incident: joined)
        XCTAssertEqual(updated.timelineSteps.last?.evidenceCategory, .openObserved)
        XCTAssertTrue(updated.recoverySteps.contains { $0.kind == .reviewTransferShare })
        coordinator.markIncidentResolved(joined)
        coordinator.reopenIncident(joined)
        let reopened = await page(.unresolved)
        XCTAssertEqual(reopened.positions.count, 2)
        XCTAssertEqual(joined.resolutionStatus(in: coordinator.resolvedIncidentEvents), .open)
    }

    func testIncidentCorrelationAndRedactedExportOmitPrivateVolumeNamesAndPaths() throws {
        let sshKey = sshDir.appendingPathComponent("id_ed25519").path
        let privateDestPath = usbMountDir.appendingPathComponent("ZbyszekPrivateUSBFolder/id_ed25519").path
        let actor = ProcessInfoRecord(
            pid: 6201,
            ppid: 6200,
            executablePath: "/bin/cp",
            processName: "cp",
            arguments: ["cp", sshKey, privateDestPath],
            ancestry: [
                AncestorProcess(pid: 6200, name: "bash", executablePath: "/bin/bash", scriptPath: "/tmp/exfil.sh", startTimeMicroseconds: 620_000)
            ],
            codeSignature: appleSigned("com.apple.cp"),
            startTimeMicroseconds: 620_001
        )
        let obs = TransferObservation(
            sourcePath: sshKey,
            sourceVaultID: "shell.ssh",
            sourceVaultName: "SSH Keys (.ssh)",
            destinationPath: privateDestPath,
            destinationRootPath: usbMountDir.path,
            destinationLabel: "SecretPersonalPassportDrive",
            destinationKind: .removableMedia,
            providerOrFilesystem: "EXFAT",
            volumeIdentifier: "UUID-PRIVATE-999",
            isApprovedDestination: false,
            confidence: .high,
            evidenceBasis: .explicitCommandOperands,
            deliveryState: .commandIntentOnly
        )
        let ev1 = AccessEvent(
            timestamp: Date(),
            actor: actor,
            vaultID: "shell.ssh",
            vaultName: "SSH Keys (.ssh)",
            vaultCategory: .shellCredential,
            touchedPath: sshKey,
            operation: "copy intent",
            verdict: .watched,
            threatKind: .removableOrCloudTransfer,
            reason: "Observed transfer intent",
            detectionLayer: "EVFILT_PROC/Exec",
            transferObservation: obs
        )
        let standalone = try XCTUnwrap(IncidentCorrelator.correlate(events: [ev1]).first)
        XCTAssertEqual(standalone.anchor.anchorPID, actor.pid)
        var write = obs
        write.confidence = .medium
        write.evidenceBasis = .matchedOpenDescriptors
        write.deliveryState = .localRemovableWriteObserved
        let ev2 = AccessEvent(
            timestamp: Date().addingTimeInterval(1),
            actor: actor,
            vaultID: "shell.ssh",
            vaultName: "SSH Keys (.ssh)",
            vaultCategory: .shellCredential,
            touchedPath: sshKey,
            operation: "destination write observed",
            verdict: .watched,
            threatKind: .removableOrCloudTransfer,
            reason: "Observed transfer write",
            detectionLayer: "VNode/libproc",
            transferObservation: write
        )

        let index = IncidentCorrelator.index(events: [ev2, ev1], markers: [])
        let incident = try XCTUnwrap(index.incidents.values.first)
        XCTAssertEqual(incident.severity, .elevated)
        XCTAssertFalse(incident.hasNetworkObservation, "Local removable/sync transfer must not be misclassified as an outbound network observation")
        XCTAssertTrue(incident.signals.contains(where: { $0.kind == .destinationTransfer }))

        let investigation = IncidentInvestigation(incident: incident)
        XCTAssertEqual(investigation.recoverySteps.filter { $0.kind == .reviewTransferDrive }.count, 1)
        XCTAssertEqual(investigation.recoverySteps.first { $0.kind == .reviewTransferDrive }?.destinationTab, .transfers)
        for language in [ResolvedLanguage.english, .polish] {
            let export = IncidentReportExporter(investigation, lang: language)
            let json = try export.json()
            let object = try XCTUnwrap(JSONSerialization.jsonObject(with: json) as? [String: Any])
            let timeline = try XCTUnwrap(object["timeline"] as? [[String: Any]])
            let decoded = try timeline.map { entry in
                let context = try XCTUnwrap(entry["context"] as? [String: Any])
                return try XCTUnwrap(context["transfer"] as? [String: Any])
            }
            XCTAssertTrue((object["signals"] as? [String])?.contains("destinationTransfer") == true)
            XCTAssertEqual(decoded.map { $0["confidence"] as? String }, ["high", "medium"])
            XCTAssertEqual(decoded.first?["destinationKind"] as? String, "removableMedia")
            XCTAssertEqual(decoded.first?["isApprovedDestination"] as? Bool, false)
            XCTAssertEqual(decoded.first?["evidenceBasis"] as? String, "explicitCommandOperands")
            XCTAssertEqual(decoded.first?["deliveryState"] as? String, "commandIntentOnly")
            XCTAssertTrue(export.text().contains(write.confidence.localizedBadge(lang: language)))
            XCTAssertTrue(export.text().contains(obs.evidenceBasis.localizedExplanation(lang: language)))
            for output in [export.text(), String(decoding: json, as: UTF8.self)] {
                for value in ["SecretPersonalPassportDrive", "ZbyszekPrivateUSBFolder", "UUID-PRIVATE-999", "EXFAT", "id_ed25519"] {
                    XCTAssertFalse(output.contains(value))
                }
            }
        }
    }
}
