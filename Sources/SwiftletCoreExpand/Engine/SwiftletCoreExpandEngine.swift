//===----------------------------------------------------------------------===//
//
//  SwiftletCoreExpandEngine.swift
//  SwiftletCoreExpand — Cross‑Package Monolithic Grand Orchestrator
//
//  Integrates the L3/L4 proxy kernel with advanced L7 features:
//  TLS MitM interception, dynamic certificate minting, JavaScript
//  plugin execution, **cron‑based scheduled scripting**, and
//  **NWPathMonitor‑driven network‑change event scripts**.
//
//===----------------------------------------------------------------------===//

import Foundation
import CryptoKit
import Network
@preconcurrency import Security
@preconcurrency import NIOCore
@preconcurrency import NIOPosix
import SwiftletCore

// MARK: - Engine State

public enum ExpandEngineState: Sendable, Equatable, CustomStringConvertible {
    case idle
    case starting
    case running
    case stopping
    case stopped

    public var description: String {
        switch self {
        case .idle: return "idle"; case .starting: return "starting"
        case .running: return "running"; case .stopping: return "stopping"
        case .stopped: return "stopped"
        }
    }
}

// MARK: - Engine Error

public enum ExpandEngineError: Error, Sendable, CustomStringConvertible {
    case alreadyRunning
    case notRunning
    case shutdownTimeout
    case rootCAGenerationFailed(reason: String)
    case scriptPreloadFailed(url: URL, reason: String)
    case manifestValidationFailed(reason: String)
    case cronParseError(expression: String, reason: String)

    public var description: String {
        switch self {
        case .alreadyRunning:              return "Engine is already running"
        case .notRunning:                  return "Engine is not running"
        case .shutdownTimeout:             return "Graceful shutdown timed out"
        case .rootCAGenerationFailed(let r): return "Root CA generation failed: \(r)"
        case .scriptPreloadFailed(let u, let r): return "Script preload failed for \(u.path): \(r)"
        case .manifestValidationFailed(let r): return "Manifest validation failed: \(r)"
        case .cronParseError(let e, let r): return "Cron parse error '\(e)': \(r)"
        }
    }
}

// MARK: - Configuration

public struct ExpandEngineConfiguration: Sendable {
    public var nodes: [ProxyNodeConfiguration]
    public var rules: [RoutingRule]
    public var mitmDomains: [String]
    public var scriptURLs: [URL]
    public var localSocksPort: UInt16
    public var localHttpPort: UInt16
    public var rootCAAlgorithm: MitMKeyAlgorithm
    public var scriptConfig: ScriptConfiguration
    /// Raw Surge/Loon‑style `.conf` text.  When set, the engine
    /// extracts `[Script]` cron/network‑changed entries, `[Host]`
    /// mappings, and `[MITM]` hostnames from the parsed manifest.
    public var configurationRawText: String?

    public init(
        nodes: [ProxyNodeConfiguration] = [],
        rules: [RoutingRule] = [],
        mitmDomains: [String] = [],
        scriptURLs: [URL] = [],
        localSocksPort: UInt16 = 1080,
        localHttpPort: UInt16 = 8080,
        rootCAAlgorithm: MitMKeyAlgorithm = .ecdsaP256,
        scriptConfig: ScriptConfiguration = .default,
        configurationRawText: String? = nil
    ) {
        self.nodes = nodes; self.rules = rules
        self.mitmDomains = mitmDomains; self.scriptURLs = scriptURLs
        self.localSocksPort = localSocksPort; self.localHttpPort = localHttpPort
        self.rootCAAlgorithm = rootCAAlgorithm; self.scriptConfig = scriptConfig
        self.configurationRawText = configurationRawText
    }
}

// MARK: - Script Manifest Entry

public struct ScriptManifestEntry: Sendable, Identifiable {
    public let url: URL
    public let source: String
    public let checksum: String
    public let isValid: Bool
    public let validationError: String?
    public var id: URL { url }
}

// MARK: - Engine Diagnostics

public struct ExpandEngineDiagnostics: Sendable {
    public let state: ExpandEngineState
    public let coreState: SwiftletEngineState
    public let cachedHostCerts: Int
    public let scriptCount: Int
    public let validScriptCount: Int
    public let poolIdleChannels: Int
    public let rootCAPEMPreview: String?
    public let mitmDomainCount: Int
    /// Number of active cron schedules.
    public let cronEntryCount: Int
    /// Whether the network‑path monitor is running.
    public let networkMonitorActive: Bool
    /// Count of network‑changed scripts registered.
    public let networkChangedScriptCount: Int
}

// MARK: - Cron Schedule

/// A parsed standard 5‑field cron expression (minute, hour, day‑of‑month,
/// month, day‑of‑week) with next‑fire calculation.
public struct CronSchedule: Sendable, CustomStringConvertible {
    /// Allowed minute values (0–59).
    public let minutes: Set<Int>
    /// Allowed hour values (0–23).
    public let hours: Set<Int>
    /// Allowed day‑of‑month values (1–31).
    public let daysOfMonth: Set<Int>
    /// Allowed month values (1–12).
    public let months: Set<Int>
    /// Allowed day‑of‑week values (0=Sun, 6=Sat).  Empty = any day.
    public let daysOfWeek: Set<Int>
    /// The raw expression string.
    public let rawExpression: String

    public var description: String { rawExpression }

    /// Parses a standard 5‑field cron expression.
    /// - Parameter expr: e.g. `"0 8 * * *"` or `"*/5 * * * *"`.
    /// - Throws: `ExpandEngineError.cronParseError` on invalid syntax.
    public static func parse(_ expr: String) throws -> CronSchedule {
        let fields = expr.split(separator: " ", omittingEmptySubsequences: true)
        guard fields.count == 5 else {
            throw ExpandEngineError.cronParseError(
                expression: expr, reason: "Expected 5 fields, got \(fields.count)"
            )
        }
        func parseField(_ raw: String.SubSequence, min: Int, max: Int, aliases: [String: Int] = [:]) throws -> Set<Int> {
            let s = String(raw).trimmingCharacters(in: .whitespaces)
            var result = Set<Int>()
            for token in s.split(separator: ",") {
                let t = String(token).trimmingCharacters(in: .whitespaces)
                if t == "*" {
                    result.formUnion(Set(min...max))
                } else if t.contains("/") {
                    let parts = t.split(separator: "/")
                    let range: ClosedRange<Int>
                    if parts[0] == "*" { range = min...max }
                    else {
                        let v = try parseValue(String(parts[0]), min: min, max: max, aliases: aliases)
                        range = v...max
                    }
                    guard let step = Int(parts[1]), step > 0 else { throw ExpandEngineError.cronParseError(expression: expr, reason: "Invalid step: \(parts[1])") }
                    for v in stride(from: range.lowerBound, through: range.upperBound, by: step) { result.insert(v) }
                } else if t.contains("-") {
                    let bounds = t.split(separator: "-")
                    let lo = try parseValue(String(bounds[0]), min: min, max: max, aliases: aliases)
                    let hi = try parseValue(String(bounds[1]), min: min, max: max, aliases: aliases)
                    result.formUnion(Set(lo...hi))
                } else {
                    result.insert(try parseValue(t, min: min, max: max, aliases: aliases))
                }
            }
            return result
        }
        func parseValue(_ s: String, min: Int, max: Int, aliases: [String: Int]) throws -> Int {
            if let a = aliases[s.lowercased()] { return a }
            guard let v = Int(s), v >= min, v <= max else { throw ExpandEngineError.cronParseError(expression: expr, reason: "Value '\(s)' out of range \(min)-\(max)") }
            return v
        }
        let dowAliases = ["sun":0,"mon":1,"tue":2,"wed":3,"thu":4,"fri":5,"sat":6]
        let monAliases = ["jan":1,"feb":2,"mar":3,"apr":4,"may":5,"jun":6,"jul":7,"aug":8,"sep":9,"oct":10,"nov":11,"dec":12]
        return CronSchedule(
            minutes:     try parseField(fields[0], min: 0, max: 59),
            hours:       try parseField(fields[1], min: 0, max: 23),
            daysOfMonth: try parseField(fields[2], min: 1, max: 31),
            months:      try parseField(fields[3], min: 1, max: 12, aliases: monAliases),
            daysOfWeek:  try parseField(fields[4], min: 0, max: 7, aliases: dowAliases),
            rawExpression: expr
        )
    }

    /// Returns the next `Date` after `after` that matches this schedule,
    /// or `nil` if no future time matches (shouldn't happen with valid cron).
    public func nextFire(after date: Date = Date()) -> Date? {
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = TimeZone.current
        // Start from the next minute.
        guard var candidate = cal.date(byAdding: .minute, value: 1, to: date) else { return nil }
        // Safety cap: don't search more than 2 years ahead.
        let deadline = cal.date(byAdding: .year, value: 2, to: date)!
        while candidate <= deadline {
            let comps = cal.dateComponents([.minute, .hour, .day, .month, .weekday, .year], from: candidate)
            guard let minute = comps.minute, let hour = comps.hour,
                  let dom = comps.day, let month = comps.month,
                  let wday = comps.weekday else { return nil }
            // weekday in Calendar is 1=Sun…7=Sat. Convert to cron 0=Sun…6=Sat.
            let cronWday = wday - 1
            let monthOK  = months.contains(month)
            let domOK    = daysOfMonth.contains(dom)
            let dowOK    = daysOfWeek.isEmpty || daysOfWeek.contains(cronWday)
            let hourOK   = hours.contains(hour)
            let minOK    = minutes.contains(minute)
            // Day matching: if both dom and dow are constrained (not full wildcards),
            // either matching suffices (standard cron OR logic).
            let dayOK: Bool
            let domWild = daysOfMonth == Set(1...31)
            let dowWild = daysOfWeek.isEmpty || daysOfWeek == Set(0...7)
            if !domWild && !dowWild { dayOK = domOK || dowOK }
            else { dayOK = domOK && dowOK }
            if monthOK && dayOK && hourOK && minOK { return candidate }
            // Jump forward efficiently.
            if !monthOK {
                guard let next = cal.date(byAdding: .month, value: 1, to: candidate) else { return nil }
                candidate = cal.date(from: cal.dateComponents([.year, .month], from: next))!
            } else if !dayOK {
                guard let next = cal.date(byAdding: .day, value: 1, to: candidate) else { return nil }
                candidate = cal.date(from: cal.dateComponents([.year, .month, .day], from: next))!
            } else if !hourOK {
                guard let next = cal.date(byAdding: .hour, value: 1, to: candidate) else { return nil }
                candidate = cal.date(from: cal.dateComponents([.year, .month, .day, .hour], from: next))!
            } else {
                guard let next = cal.date(byAdding: .minute, value: 1, to: candidate) else { return nil }
                candidate = cal.date(from: cal.dateComponents([.year, .month, .day, .hour, .minute], from: next))!
            }
        }
        return nil
    }
}

// MARK: - Cron Entry

/// A parsed cron‑schedule paired with its JavaScript payload.
public struct CronEntry: Sendable, Identifiable {
    public let id: String
    public let schedule: CronSchedule
    public let scriptSource: String
    public let name: String

    public init(id: String = UUID().uuidString, schedule: CronSchedule, scriptSource: String, name: String = "") {
        self.id = id; self.schedule = schedule; self.scriptSource = scriptSource; self.name = name
    }
}

// MARK: - Network Change Entry

public struct NetworkChangeEntry: Sendable, Identifiable {
    public let id: String
    public let scriptSource: String
    public let name: String

    public init(id: String = UUID().uuidString, scriptSource: String, name: String = "") {
        self.id = id; self.scriptSource = scriptSource; self.name = name
    }
}

// MARK: - Cron Engine

/// Manages background cron‑schedule Tasks.  Each cron entry runs in
/// its own detached `Task` that sleeps until the next fire time,
/// executes the script, then repeats.
public final class CronEngine: @unchecked Sendable {
    private var tasks: [String: Task<Void, Never>] = [:]
    private let executor: JavaScriptPluginExecutor
    private let lock = NSLock()

    public init(executor: JavaScriptPluginExecutor) {
        self.executor = executor
    }

    /// Starts a cron timer for the given entry.  The task loops
    /// indefinitely until `stop()` or `stopAll()` is called.
    public func start(entry: CronEntry) {
        lock.lock()
        guard tasks[entry.id] == nil else { lock.unlock(); return }
        lock.unlock()

        let task = Task { [weak self] in
            guard let self = self else { return }
            var iteration = 0
            while !Task.isCancelled {
                // Calculate next fire time in the local timezone.
                guard let next = entry.schedule.nextFire() else { break }
                let interval = next.timeIntervalSinceNow
                if interval > 0 {
                    try? await Task.sleep(nanoseconds: UInt64(max(0.1, interval) * 1_000_000_000))
                }
                if Task.isCancelled { break }
                // Execute script in an isolated sandbox.
                let probe = ScriptHTTPRequest(
                    url: "cron://\(entry.name.isEmpty ? entry.id : entry.name)/\(iteration)",
                    method: "CRON", headers: [:]
                )
                _ = try? await self.executor.execute(
                    script: entry.scriptSource, request: probe,
                    config: ScriptConfiguration(timeoutSeconds: 30, allowNetworkAccess: true)
                )
                iteration &+= 1
            }
        }
        lock.lock()
        tasks[entry.id] = task
        lock.unlock()
    }

    /// Stops the cron task for `entryID`.
    public func stop(entryID: String) {
        lock.lock()
        let task = tasks.removeValue(forKey: entryID)
        lock.unlock()
        task?.cancel()
    }

    /// Stops all cron tasks.
    public func stopAll() {
        lock.lock()
        let all = tasks
        tasks.removeAll()
        lock.unlock()
        for (_, t) in all { t.cancel() }
    }

    /// Number of active cron tasks.
    public var activeCount: Int {
        lock.withLock { tasks.count }
    }
}

// MARK: - Network Path Monitor

/// Wraps Apple's `NWPathMonitor` to deliver network‑change events as
/// async callbacks.  Each path update fires all registered scripts
/// through the sandbox engine.
public final class NetworkPathMonitor: @unchecked Sendable {
    private let monitor: NWPathMonitor
    private let monitorQueue: DispatchQueue
    private let executor: JavaScriptPluginExecutor
    private var entries: [NetworkChangeEntry] = []
    private let entryLock = NSLock()
    private var isStarted = false

    public init(executor: JavaScriptPluginExecutor) {
        self.executor = executor
        self.monitor = NWPathMonitor()
        self.monitorQueue = DispatchQueue(label: "com.swiftlet.network-monitor", qos: .utility)
    }

    /// Registers network‑changed scripts and begins monitoring.
    public func start(entries: [NetworkChangeEntry]) {
        entryLock.lock()
        self.entries = entries
        entryLock.unlock()
        guard !isStarted else { return }
        isStarted = true
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self = self, path.status == .satisfied else { return }
            let scripts: [NetworkChangeEntry]
            self.entryLock.lock()
            scripts = self.entries
            self.entryLock.unlock()
            for entry in scripts {
                let probe = ScriptHTTPRequest(
                    url: "network-changed://\(entry.name.isEmpty ? "trigger" : entry.name)",
                    method: "NETWORK-CHANGED",
                    headers: [
                        "x-network-interface": path.availableInterfaces.first?.name ?? "unknown",
                        "x-network-expensive": path.isExpensive ? "true" : "false",
                        "x-network-constrained": path.isConstrained ? "true" : "false",
                    ]
                )
                Task {
                    _ = try? await self.executor.execute(
                        script: entry.scriptSource, request: probe,
                        config: ScriptConfiguration(timeoutSeconds: 15, allowNetworkAccess: true)
                    )
                }
            }
        }
        monitor.start(queue: monitorQueue)
    }

    /// Stops monitoring and clears registered scripts.
    public func stop() {
        monitor.cancel()
        isStarted = false
        entryLock.lock()
        entries.removeAll()
        entryLock.unlock()
    }

    /// Number of registered network‑changed scripts.
    public var registeredCount: Int {
        entryLock.withLock { entries.count }
    }

    public var active: Bool { isStarted }
}

// MARK: - SwiftletCore Expand Engine

public final class SwiftletCoreExpandEngine: @unchecked Sendable {

    // MARK: - State
    public private(set) var state: ExpandEngineState = .idle

    // MARK: - Sub‑components
    private let coreEngine: SwiftletEngine
    private let certManager: MitMCertificateManager
    private let scriptExecutor: JavaScriptPluginExecutor
    private let cronEngine: CronEngine
    private let networkMonitor: NetworkPathMonitor
    /// A dedicated routing engine for `$proxy` group management.
    /// JS scripts mutate groups through this engine via the
    /// `$proxy.select(groupName, optionName)` bridge.
    private let expandRoutingEngine: RoutingEngine

    // MARK: - Configuration Cache
    private var configuration: ExpandEngineConfiguration?
    private var scriptManifest: [ScriptManifestEntry] = []
    private var mitmPolicy: PatternMitMPolicy?
    private var cronEntries: [CronEntry] = []
    private var networkChangeEntries: [NetworkChangeEntry] = []

    // MARK: - Initialisation

    public init() {
        self.coreEngine = SwiftletEngine()
        self.expandRoutingEngine = RoutingEngine()
        let exec = JavaScriptPluginExecutor(
            routingEngine: expandRoutingEngine
        )
        self.certManager    = MitMCertificateManager()
        self.scriptExecutor = exec
        self.cronEngine     = CronEngine(executor: exec)
        self.networkMonitor = NetworkPathMonitor(executor: exec)
    }

    // MARK: - Start (Configuration)

    public func start(configuration: ExpandEngineConfiguration) async throws {
        guard state == .idle || state == .stopped else { throw ExpandEngineError.alreadyRunning }
        state = .starting
        self.configuration = configuration

        do {
            // ── 0. Harvest manifest from raw config text ───────────
            let manifest: UnifiedConfigurationResult?
            if let raw = configuration.configurationRawText, !raw.isEmpty {
                manifest = UnifiedConfigurationParser.parse(raw)
            } else { manifest = nil }

            // ── 1. Validate ────────────────────────────────────────
            try validateConfiguration(configuration, manifest: manifest)

            // ── 2. Root CA ─────────────────────────────────────────
            try await certManager.initializeRootCA(algorithm: configuration.rootCAAlgorithm)
            guard await certManager.rootCAPEMString() != nil else {
                throw ExpandEngineError.rootCAGenerationFailed(reason: "PEM export returned nil")
            }

            // ── 3. Pre‑load scripts ────────────────────────────────
            scriptManifest = try await preloadScripts(configuration.scriptURLs)

            // ── 4. Extract cron & network‑changed entries ──────────
            cronEntries = []
            networkChangeEntries = []
            if let m = manifest {
                try await harvestScriptEntries(manifest: m, baseDir: nil)
            }

            // ── 4.5 Register proxy groups for $proxy bridge ────────
            if let m = manifest {
                for parsed in m.proxyGroups {
                    let group = ProxyGroup(
                        name: parsed.name,
                        type: parsed.type == "url-test"
                            ? .urlTest(url: URL(string: parsed.url ?? "http://localhost/")!,
                                       interval: parsed.interval,
                                       tolerance: parsed.tolerance)
                            : .select,
                        options: parsed.options
                    )
                    await expandRoutingEngine.registerGroup(group)
                    // Start probing for url-test groups.
                    let groupType = await group.type
                    if case .urlTest = groupType { await group.startProbing() }
                }
            }

            // ── 5. MitM policy ─────────────────────────────────────
            var mitmDomains = configuration.mitmDomains
            if let m = manifest { mitmDomains.append(contentsOf: m.mitmHostnames) }
            if !mitmDomains.isEmpty { mitmPolicy = PatternMitMPolicy(patterns: mitmDomains) }

            // ── 6. Host mappings (inject as routing rules) ─────────
            var rules = configuration.rules
            if let m = manifest {
                for (_, ip) in m.hosts {
                    if let addr = parseIPv4(ip) {
                        rules.append(.ipv4CIDR(network: addr, prefixLength: 32, decision: .proxy))
                    }
                }
            }

            // ── 7. Merge manifest nodes ────────────────────────────
            var nodes = configuration.nodes
            if let m = manifest { nodes.append(contentsOf: m.nodes) }

            // ── 8. Ignite core engine ──────────────────────────────
            try await coreEngine.start(
                nodes: nodes, rules: rules,
                localSocksPort: configuration.localSocksPort,
                localHttpPort: configuration.localHttpPort
            )

            // ── 9. Start cron engine ───────────────────────────────
            for entry in cronEntries { cronEngine.start(entry: entry) }

            // ── 10. Start network monitor ──────────────────────────
            if !networkChangeEntries.isEmpty {
                networkMonitor.start(entries: networkChangeEntries)
            }

            state = .running
        } catch {
            state = .stopped
            throw error
        }
    }

    // MARK: - Start (Raw Config Text)

    /// Convenience: parses Surge/Loon‑style `.conf` text, merges with
    /// sensible defaults, and starts the engine.
    public func start(configurationRawText: String) async throws {
        let config = ExpandEngineConfiguration(
            nodes: [], rules: [], mitmDomains: [],
            scriptURLs: [], localSocksPort: 1080, localHttpPort: 8080,
            rootCAAlgorithm: .ecdsaP256,
            scriptConfig: .default,
            configurationRawText: configurationRawText
        )
        try await start(configuration: config)
    }

    // MARK: - Shutdown

    public func shutdown() async throws {
        guard state == .running else { throw ExpandEngineError.notRunning }
        state = .stopping

        // ── Stop background services ───────────────────────────────
        cronEngine.stopAll()
        networkMonitor.stop()

        // ── Reset routing engine (clears $proxy groups) ─────────────
        await expandRoutingEngine.reset()

        // ── Purge caches ───────────────────────────────────────────
        await certManager.evictAllHosts()
        mitmPolicy = nil
        scriptManifest.removeAll()
        cronEntries.removeAll()
        networkChangeEntries.removeAll()

        // ── Shut down core ─────────────────────────────────────────
        try await coreEngine.shutdown()

        configuration = nil
        state = .stopped
    }

    // MARK: - Public Accessors

    public func rootCAPEMString() async -> String? { await certManager.rootCAPEMString() }
    public func impersonateSpec(for host: String) async throws -> (SecKey, SecCertificate) {
        try await certManager.impersonateSpec(for: host)
    }
    public func executeScript(_ script: String, request: ScriptHTTPRequest,
                               initialResponse: ScriptHTTPResponse = ScriptHTTPResponse(),
                               config: ScriptConfiguration? = nil) async throws -> ScriptExecutionResult {
        try await scriptExecutor.execute(script: script, request: request,
                                          initialResponse: initialResponse,
                                          config: config ?? configuration?.scriptConfig)
    }
    public var loadedScripts: [ScriptManifestEntry] { scriptManifest }
    public var activeCronEntries: [CronEntry] { cronEntries }
    public var activeNetworkChangeEntries: [NetworkChangeEntry] { networkChangeEntries }
    public var localSocksPort: UInt16 { coreEngine.localSocksPort }
    public var localHttpPort: UInt16 { coreEngine.localHttpPort }
    public var activeMitMPolicy: MitMPolicy? { mitmPolicy }

    // MARK: - Diagnostics

    public func diagnostics() async -> ExpandEngineDiagnostics {
        ExpandEngineDiagnostics(
            state: state, coreState: coreEngine.state,
            cachedHostCerts: await certManager.cachedHostCount,
            scriptCount: scriptManifest.count,
            validScriptCount: scriptManifest.filter(\.isValid).count,
            poolIdleChannels: await coreEngine.poolIdleChannels,
            rootCAPEMPreview: await {
                if let pem = await certManager.rootCAPEMString() { return String(pem.prefix(64)) }
                return nil
            }(),
            mitmDomainCount: configuration?.mitmDomains.count ?? 0,
            cronEntryCount: cronEngine.activeCount,
            networkMonitorActive: networkMonitor.active,
            networkChangedScriptCount: networkMonitor.registeredCount
        )
    }

    // MARK: - Manifest Harvesting

    /// Extracts cron entries, network‑changed entries, and optional
    /// plugin script URLs from the parsed manifest's `scriptConfigs`.
    private func harvestScriptEntries(manifest: UnifiedConfigurationResult,
                                       baseDir: URL?) async throws {
        for entry in manifest.scriptConfigs {
            guard let path = entry["path"], !path.isEmpty else { continue }
            let scriptType = entry["type"]?.lowercased() ?? ""
            // Resolve the script source.
            let source: String
            if let bd = baseDir {
                let fileURL = bd.appendingPathComponent(path)
                guard FileManager.default.isReadableFile(atPath: fileURL.path) else {
                    continue // Skip unreachable plugin files gracefully.
                }
                source = (try? String(contentsOf: fileURL, encoding: .utf8)) ?? ""
            } else {
                // `path` may be an absolute path or the script may have
                // been pre‑loaded into `scriptURLs`.  Try the manifest first.
                if let preloaded = scriptManifest.first(where: { $0.url.path.hasSuffix(path) || $0.url.lastPathComponent == path }) {
                    source = preloaded.source
                } else {
                    continue
                }
            }
            guard !source.isEmpty else { continue }

            switch scriptType {
            case "cron":
                guard let cronExpr = entry["cronexpr"], !cronExpr.isEmpty else {
                    throw ExpandEngineError.cronParseError(expression: path, reason: "Missing 'cronexpr' for cron script")
                }
                let schedule = try CronSchedule.parse(cronExpr)
                let name = path.components(separatedBy: "/").last ?? path
                cronEntries.append(CronEntry(schedule: schedule, scriptSource: source, name: name))
            case "network-changed", "network_changed", "networkchanged":
                let name = path.components(separatedBy: "/").last ?? path
                networkChangeEntries.append(NetworkChangeEntry(scriptSource: source, name: name))
            default:
                // Generic script — validate and add to manifest if not already present.
                break
            }
        }
    }

    // MARK: - Validation

    private func validateConfiguration(_ config: ExpandEngineConfiguration,
                                        manifest: UnifiedConfigurationResult?) throws {
        let hasNodes   = !config.nodes.isEmpty || (manifest?.nodes.isEmpty == false)
        let hasMitM    = !config.mitmDomains.isEmpty || (manifest?.mitmHostnames.isEmpty == false)
        let hasScripts = !config.scriptURLs.isEmpty || (manifest?.scriptConfigs.isEmpty == false)
        let hasRawText = config.configurationRawText != nil && !(config.configurationRawText?.isEmpty ?? true)
        guard hasNodes || hasMitM || hasScripts || hasRawText else {
            throw ExpandEngineError.manifestValidationFailed(
                reason: "Configuration must include at least one proxy node, MitM domain, script URL, or raw config text"
            )
        }
        for url in config.scriptURLs {
            guard FileManager.default.isReadableFile(atPath: url.path) else {
                throw ExpandEngineError.scriptPreloadFailed(url: url, reason: "File not found at \(url.path)")
            }
        }
    }

    // MARK: - Script Pre‑loading

    private func preloadScripts(_ urls: [URL]) async throws -> [ScriptManifestEntry] {
        var manifest: [ScriptManifestEntry] = []
        for url in urls {
            let source: String
            do { source = try String(contentsOf: url, encoding: .utf8) }
            catch { throw ExpandEngineError.scriptPreloadFailed(url: url, reason: "Could not read file: \(error.localizedDescription)") }
            let checksum = sha256(source)
            let (isValid, errorMsg) = await validateScriptSyntax(source)
            manifest.append(ScriptManifestEntry(url: url, source: source, checksum: checksum, isValid: isValid, validationError: errorMsg))
        }
        return manifest
    }

    private func validateScriptSyntax(_ source: String) async -> (isValid: Bool, error: String?) {
        let probe = ScriptHTTPRequest(url: "http://validation.local", method: "GET", headers: [:])
        do {
            _ = try await scriptExecutor.execute(script: source, request: probe,
                config: ScriptConfiguration(timeoutSeconds: 2.0, allowNetworkAccess: false, httpClientEnabled: false))
            return (true, nil)
        } catch let error as JavaScriptPluginError {
            if case .scriptException(let msg, let line) = error { return (false, "Line \(line): \(msg)") }
            return (false, "\(error)")
        } catch { return (false, "\(error)") }
    }

    private func sha256(_ string: String) -> String {
        SHA256.hash(data: Data(string.utf8)).map { String(format: "%02x", $0) }.joined()
    }
}

/// Parses a dotted‑decimal IPv4 string to `UInt32` (host byte order).
private func parseIPv4(_ string: String) -> UInt32? {
    let octets = string.split(separator: ".", omittingEmptySubsequences: false)
    guard octets.count == 4 else { return nil }
    var result: UInt32 = 0
    for (i, o) in octets.enumerated() {
        guard let v = UInt8(o), String(v) == String(o) else { return nil }
        result |= UInt32(v) << ((3 - i) * 8)
    }
    return result
}

// MARK: - Convenience Extensions

extension ExpandEngineConfiguration {
    public static let testMock = ExpandEngineConfiguration(
        nodes: [.shadowsocks(host: "127.0.0.1", port: 8388, cipher: "chacha20-ietf-poly1305", password: "test-password", obfsMode: nil, obfsHost: nil)],
        rules: [.domainSuffix("test.local", decision: .proxy)],
        mitmDomains: ["*.test.local", "example.com"],
        scriptURLs: [], localSocksPort: 0, localHttpPort: 0,
        rootCAAlgorithm: .ecdsaP256, scriptConfig: .default
    )
}
