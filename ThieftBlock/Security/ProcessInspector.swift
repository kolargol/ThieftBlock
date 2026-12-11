import Darwin
import Foundation

public final class ProcessInspector: @unchecked Sendable {
    public static let shared = ProcessInspector()

    private let signatureInspector: CodeSignatureInspector

    private static let packageManagers: Set<String> = [
        "npm", "npx", "pnpm", "yarn", "bun",
        "pip", "pip3", "uv", "poetry", "conda",
        "cargo", "gem", "bundle", "composer", "go"
    ]

    private static let dangerousEnvPrefixes: [String] = [
        "DYLD_INSERT_LIBRARIES=",
        "DYLD_FRAMEWORK_PATH=",
        "DYLD_LIBRARY_PATH=",
        "ELECTRON_RUN_AS_NODE=1",
        "ELECTRON_RUN_AS_NODE=true"
    ]

    private static let dangerousArgSubstrings: [String] = [
        "--remote-debugging-port",
        "--remote-allow-origins",
        "--headless"
    ]

    public init(signatureInspector: CodeSignatureInspector = .shared) {
        self.signatureInspector = signatureInspector
    }

    public func inspectProcess(pid: Int32) -> ProcessInfoRecord? {
        guard pid > 0 else { return nil }

        var bsd = proc_bsdinfo()
        let bsdSize = proc_pidinfo(
            pid,
            PROC_PIDTBSDINFO,
            0,
            &bsd,
            Int32(MemoryLayout<proc_bsdinfo>.size)
        )
        guard bsdSize == Int32(MemoryLayout<proc_bsdinfo>.size) else {
            return nil
        }

        let execPath = Self.executablePath(for: pid) ?? Self.commName(from: bsd)
        let procName = URL(fileURLWithPath: execPath).lastPathComponent.isEmpty
            ? Self.commName(from: bsd)
            : URL(fileURLWithPath: execPath).lastPathComponent

        let (args, envVars) = Self.argumentsAndEnvironment(for: pid)

        var suspicious: [String] = []
        for env in envVars {
            for prefix in Self.dangerousEnvPrefixes where env.hasPrefix(prefix) {
                let key = env.components(separatedBy: "=").first ?? env
                if !suspicious.contains(key) {
                    suspicious.append(key)
                }
            }
        }
        for arg in args {
            for needle in Self.dangerousArgSubstrings where arg.contains(needle) {
                if !suspicious.contains(needle) {
                    suspicious.append(needle)
                }
            }
        }

        let ancestry = Self.buildAncestry(startingFromPPID: Int32(bsd.pbi_ppid))
        let supplyChain = Self.detectSupplyChain(
            actorName: procName,
            actorArgs: args,
            ancestry: ancestry
        )
        let sig = signatureInspector.inspect(executableOrBundlePath: execPath)

        return ProcessInfoRecord(
            pid: pid,
            ppid: Int32(bsd.pbi_ppid),
            uid: bsd.pbi_uid,
            executablePath: execPath,
            processName: procName,
            arguments: args,
            suspiciousFlags: suspicious,
            ancestry: ancestry,
            codeSignature: sig,
            supplyChainManager: supplyChain
        )
    }

    public static func executablePath(for pid: Int32) -> String? {
        var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        let ret = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        guard ret > 0 else { return nil }
        return String(cString: buffer)
    }

    /// Resolves the live Current Working Directory (`cwd`) of `pid` via `PROC_PIDVNODEPATHINFO`,
    /// enabling accurate attribution of relative shell commands such as `cd ~/.ssh && cat key`.
    public static func currentWorkingDirectory(for pid: Int32) -> String? {
        var vpi = proc_vnodepathinfo()
        let sz = proc_pidinfo(
            pid,
            PROC_PIDVNODEPATHINFO,
            0,
            &vpi,
            Int32(MemoryLayout<proc_vnodepathinfo>.size)
        )
        guard sz == Int32(MemoryLayout<proc_vnodepathinfo>.size) else { return nil }
        let path = withUnsafePointer(to: &vpi.pvi_cdir.vip_path) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXPATHLEN)) { cStr in
                String(cString: cStr)
            }
        }
        return path.isEmpty ? nil : path
    }

    /// Returns immediate child PIDs of `parentPID` via `proc_listchildpids`.
    public static func listChildPIDs(of parentPID: Int32) -> [Int32] {
        var kids = [Int32](repeating: 0, count: 64)
        let count = kids.withUnsafeMutableBufferPointer { buf in
            proc_listchildpids(parentPID, buf.baseAddress, Int32(buf.count * MemoryLayout<Int32>.size))
        }
        guard count > 0 else { return [] }
        return Array(kids.prefix(Int(min(count, Int32(kids.count))))).filter { $0 > 1 }
    }

    public static func listUserPIDs(uid: uid_t = getuid()) -> [Int32] {
        let estimatedCount = proc_listpids(UInt32(PROC_ALL_PIDS), 0, nil, 0)
        guard estimatedCount > 0 else { return [] }
        let capacity = Int(estimatedCount) / MemoryLayout<Int32>.size + 64
        var pids = [Int32](repeating: 0, count: capacity)
        let bytesReturned = pids.withUnsafeMutableBytes { rawBuf in
            proc_listpids(UInt32(PROC_ALL_PIDS), 0, rawBuf.baseAddress, Int32(rawBuf.count))
        }
        guard bytesReturned > 0 else { return [] }
        let count = Int(bytesReturned) / MemoryLayout<Int32>.size
        let selfPID = getpid()

        var result: [Int32] = []
        result.reserveCapacity(count)
        for i in 0..<count {
            let pid = pids[i]
            guard pid > 1, pid != selfPID else { continue }
            var bsd = proc_bsdinfo()
            let sz = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, Int32(MemoryLayout<proc_bsdinfo>.size))
            if sz == Int32(MemoryLayout<proc_bsdinfo>.size), bsd.pbi_uid == uid {
                result.append(pid)
            }
        }
        return result
    }

    /// Inspects open vnode file descriptors of `pid` using macOS `proc_pidfdinfo` (`PROC_PIDFDVNODEPATHINFO`).
    public static func openFilePaths(for pid: Int32) -> [String] {
        let byteSize = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
        guard byteSize > 0 else { return [] }
        let fdCount = Int(byteSize) / MemoryLayout<proc_fdinfo>.size
        guard fdCount > 0 else { return [] }

        var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: fdCount)
        let actualBytes = fds.withUnsafeMutableBytes { rawBuf in
            proc_pidinfo(pid, PROC_PIDLISTFDS, 0, rawBuf.baseAddress, Int32(rawBuf.count))
        }
        guard actualBytes > 0 else { return [] }
        let actualCount = Int(actualBytes) / MemoryLayout<proc_fdinfo>.size

        var paths: [String] = []
        for idx in 0..<min(actualCount, 256) {
            let fd = fds[idx]
            // PROX_FDTYPE_VNODE == 1
            guard fd.proc_fdtype == 1 else { continue }
            var vnodeInfo = vnode_fdinfowithpath()
            let vnodeBytes = proc_pidfdinfo(
                pid,
                fd.proc_fd,
                PROC_PIDFDVNODEPATHINFO,
                &vnodeInfo,
                Int32(MemoryLayout<vnode_fdinfowithpath>.size)
            )
            if vnodeBytes == Int32(MemoryLayout<vnode_fdinfowithpath>.size) {
                let path = withUnsafePointer(to: &vnodeInfo.pvip.vip_path) { ptr -> String in
                    ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXPATHLEN)) { cStr in
                        String(cString: cStr)
                    }
                }
                if !path.isEmpty {
                    paths.append(path)
                }
            }
        }
        return paths
    }

    /// Reads argv and environment variables of a same-UID process via `sysctl` `KERN_PROCARGS2`.
    public static func argumentsAndEnvironment(for pid: Int32) -> (args: [String], env: [String]) {
        var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var size: Int = 0
        guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size, size <= 512 * 1024 else {
            return ([], [])
        }
        var buffer = [UInt8](repeating: 0, count: size)
        guard sysctl(&mib, 3, &buffer, &size, nil, 0) == 0 else {
            return ([], [])
        }

        let argc: Int32 = buffer.withUnsafeBytes { raw in
            raw.load(as: Int32.self)
        }
        guard argc >= 0, argc < 4096 else { return ([], []) }

        var cursor = MemoryLayout<Int32>.size
        // Skip saved exec_path string
        while cursor < size && buffer[cursor] != 0 { cursor += 1 }
        while cursor < size && buffer[cursor] == 0 { cursor += 1 }

        var args: [String] = []
        var env: [String] = []

        while cursor < size {
            let start = cursor
            while cursor < size && buffer[cursor] != 0 {
                cursor += 1
            }
            if cursor > start {
                let slice = buffer[start..<cursor]
                if let text = String(bytes: slice, encoding: .utf8) {
                    if args.count < Int(argc) {
                        args.append(text)
                    } else {
                        env.append(text)
                    }
                }
            }
            while cursor < size && buffer[cursor] == 0 {
                cursor += 1
            }
            if args.count >= Int(argc) && env.count >= 128 {
                break
            }
        }
        return (args, env)
    }

    private static func buildAncestry(startingFromPPID startPPID: Int32) -> [AncestorProcess] {
        var chain: [AncestorProcess] = []
        var current = startPPID
        var visited = Set<Int32>()
        while current > 1 && chain.count < 6 && !visited.contains(current) {
            visited.insert(current)
            var bsd = proc_bsdinfo()
            let sz = proc_pidinfo(current, PROC_PIDTBSDINFO, 0, &bsd, Int32(MemoryLayout<proc_bsdinfo>.size))
            guard sz == Int32(MemoryLayout<proc_bsdinfo>.size) else { break }
            let path = executablePath(for: current) ?? commName(from: bsd)
            let name = URL(fileURLWithPath: path).lastPathComponent.isEmpty
                ? commName(from: bsd)
                : URL(fileURLWithPath: path).lastPathComponent
            chain.insert(AncestorProcess(pid: current, name: name, executablePath: path), at: 0)
            current = Int32(bsd.pbi_ppid)
        }
        return chain
    }

    private static func detectSupplyChain(
        actorName: String,
        actorArgs: [String],
        ancestry: [AncestorProcess]
    ) -> String? {
        if packageManagers.contains(actorName.lowercased()) {
            return actorName
        }
        for anc in ancestry {
            let lower = anc.name.lowercased()
            if packageManagers.contains(lower) {
                return anc.name
            }
        }
        for arg in actorArgs {
            if arg.contains("node_modules/.bin") || arg.contains("postinstall") || arg.contains("site-packages") {
                return "package-script"
            }
        }
        return nil
    }

    private static func commName(from bsd: proc_bsdinfo) -> String {
        var copy = bsd.pbi_comm
        return withUnsafePointer(to: &copy) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAXCOMLEN)) { cStr in
                String(cString: cStr)
            }
        }
    }
}
