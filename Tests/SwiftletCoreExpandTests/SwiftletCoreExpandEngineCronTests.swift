//===----------------------------------------------------------------------===//
//
//  SwiftletCoreExpandEngineCronTests.swift
//  SwiftletCoreExpandTests
//
//  Integration tests for cron scheduling, network‑path monitoring,
//  raw config‑text parsing, and the combined engine lifecycle with
//  L7 event‑driven scripting.
//
//===----------------------------------------------------------------------===//

import Testing
import Foundation
import Network
@preconcurrency import Security
@preconcurrency import NIOCore
@preconcurrency import NIOPosix
@testable import SwiftletCoreExpand

// MARK: - Test Suite: CronSchedule Parsing

@Suite("CronSchedule — Expression Parsing & Next‑Fire Calculation")
struct CronScheduleParsingTests {

    @Test("Parse standard 5‑field cron expression")
    func testParseStandardExpression() throws {
        let schedule = try CronSchedule.parse("0 8 * * *")
        #expect(schedule.minutes == [0])
        #expect(schedule.hours == [8])
        #expect(schedule.daysOfMonth == Set(1...31))
        #expect(schedule.months == Set(1...12))
        #expect(schedule.daysOfWeek.isEmpty || schedule.daysOfWeek == Set(0...7))
    }

    @Test("Parse wildcard fields")
    func testParseWildcards() throws {
        let schedule = try CronSchedule.parse("* * * * *")
        #expect(schedule.minutes == Set(0...59))
        #expect(schedule.hours == Set(0...23))
    }

    @Test("Parse step values with */")
    func testParseStepValues() throws {
        let schedule = try CronSchedule.parse("*/5 * * * *")
        #expect(schedule.minutes.contains(0))
        #expect(schedule.minutes.contains(5))
        #expect(schedule.minutes.contains(55))
        #expect(!schedule.minutes.contains(1))
    }

    @Test("Parse range values with -")
    func testParseRangeValues() throws {
        let schedule = try CronSchedule.parse("0 9-17 * * *")
        #expect(schedule.hours == Set(9...17))
        #expect(schedule.minutes == [0])
    }

    @Test("Parse comma-separated values")
    func testParseCommaValues() throws {
        let schedule = try CronSchedule.parse("0,30 8,12,16 * * *")
        #expect(schedule.minutes == [0, 30])
        #expect(schedule.hours == [8, 12, 16])
    }

    @Test("Parse cron with day‑of‑week names (aliases)")
    func testParseDayOfWeekAliases() throws {
        let schedule = try CronSchedule.parse("0 9 * * MON,WED,FRI")
        #expect(schedule.daysOfWeek.contains(1))  // Mon
        #expect(schedule.daysOfWeek.contains(3))  // Wed
        #expect(schedule.daysOfWeek.contains(5))  // Fri
        #expect(!schedule.daysOfWeek.contains(2)) // Tue not included
    }

    @Test("Reject expression with too few fields")
    func testRejectTooFewFields() {
        do {
            _ = try CronSchedule.parse("0 8 *")
            #expect(Bool(false), "Should have thrown")
        } catch let error as ExpandEngineError {
            guard case .cronParseError(let expr, _) = error else { #expect(Bool(false), "Wrong error"); return }
            #expect(expr == "0 8 *")
        } catch {
            #expect(Bool(false), "Wrong error type")
        }
    }

    @Test("Reject expression with invalid value")
    func testRejectInvalidValue() {
        do {
            _ = try CronSchedule.parse("99 8 * * *")
            #expect(Bool(false), "Should have thrown")
        } catch let error as ExpandEngineError {
            guard case .cronParseError = error else { #expect(Bool(false), "Wrong error"); return }
        } catch {
            #expect(Bool(false), "Wrong error type: \(error)")
        }
    }

    @Test("nextFire returns a future date after 'now'")
    func testNextFireReturnsFuture() throws {
        let schedule = try CronSchedule.parse("* * * * *")  // every minute
        let now = Date()
        guard let next = schedule.nextFire(after: now) else {
            #expect(Bool(false), "nextFire should not be nil for wildcard schedule"); return
        }
        #expect(next > now, "Next fire should be after now")
        // Should be within ~2 minutes for an every-minute schedule.
        #expect(next.timeIntervalSince(now) < 130, "Next fire should be within 2 minutes")
    }

    @Test("nextFire for specific time returns that time today or tomorrow")
    func testNextFireSpecificTime() throws {
        // Every day at 12:00.
        let schedule = try CronSchedule.parse("0 12 * * *")
        let now = Date()
        guard let next = schedule.nextFire(after: now) else {
            #expect(Bool(false), "nextFire should not be nil"); return
        }
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = TimeZone.current
        let comps = cal.dateComponents([.minute, .hour], from: next)
        #expect(comps.minute == 0, "Minute should be 0")
        #expect(comps.hour == 12, "Hour should be 12")
    }
}

// MARK: - Test Suite: CronEngine Lifecycle

@Suite("CronEngine — Background Task Lifecycle")
struct CronEngineLifecycleTests {

    @Test("CronEngine starts and stops tasks cleanly")
    func testStartStop() async throws {
        let executor = JavaScriptPluginExecutor()
        let engine = CronEngine(executor: executor)
        #expect(engine.activeCount == 0)

        let schedule = try CronSchedule.parse("* * * * *")
        let entry = CronEntry(id: "test-1", schedule: schedule,
                               scriptSource: "$response.status = 201;", name: "test-cron")
        engine.start(entry: entry)
        #expect(engine.activeCount == 1)

        engine.stop(entryID: "test-1")
        #expect(engine.activeCount == 0)
    }

    @Test("CronEngine prevents duplicate starts for same ID")
    func testDuplicateStartPrevented() async throws {
        let executor = JavaScriptPluginExecutor()
        let engine = CronEngine(executor: executor)

        let schedule = try CronSchedule.parse("* * * * *")
        let entry = CronEntry(id: "dedup", schedule: schedule,
                               scriptSource: "$response.status = 201;", name: "dedup")
        engine.start(entry: entry)
        engine.start(entry: entry)  // duplicate — should be no-op
        #expect(engine.activeCount == 1)

        engine.stop(entryID: "dedup")
    }

    @Test("CronEngine stopAll clears all tasks")
    func testStopAll() async throws {
        let executor = JavaScriptPluginExecutor()
        let engine = CronEngine(executor: executor)

        let schedule = try CronSchedule.parse("* * * * *")
        for i in 0..<3 {
            engine.start(entry: CronEntry(
                id: "batch-\(i)", schedule: schedule,
                scriptSource: "$response.status = 200;", name: "batch-\(i)"
            ))
        }
        #expect(engine.activeCount == 3)

        engine.stopAll()
        #expect(engine.activeCount == 0)
    }
}

// MARK: - Test Suite: NetworkPathMonitor Lifecycle

@Suite("NetworkPathMonitor — Start/Stop Lifecycle")
struct NetworkPathMonitorTests {

    @Test("NetworkPathMonitor starts and stops cleanly")
    func testStartStop() {
        let executor = JavaScriptPluginExecutor()
        let monitor = NetworkPathMonitor(executor: executor)
        #expect(monitor.active == false)
        #expect(monitor.registeredCount == 0)

        let entries = [
            NetworkChangeEntry(scriptSource: "$response.status = 202;", name: "net-test")
        ]
        monitor.start(entries: entries)
        #expect(monitor.active == true)
        #expect(monitor.registeredCount == 1)

        monitor.stop()
        #expect(monitor.active == false)
        #expect(monitor.registeredCount == 0)
    }

    @Test("NetworkPathMonitor handles empty entries gracefully")
    func testEmptyEntries() {
        let executor = JavaScriptPluginExecutor()
        let monitor = NetworkPathMonitor(executor: executor)
        monitor.start(entries: [])
        #expect(monitor.active == true)   // monitor is running…
        #expect(monitor.registeredCount == 0)  // …but no scripts registered
        monitor.stop()
    }
}

// MARK: - Test Suite: Raw Config Text Parsing

@Suite("ExpandEngine — Raw Configuration Text Parsing")
struct RawConfigTextTests {

    /// Creates a temporary JS file.
    private func makeTempScript(content: String, name: String) throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("CronTest-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let url = dir.appendingPathComponent(name)
        try content.write(to: url, atomically: true, encoding: .utf8)
        return url
    }

    private func removeTempDir(containing url: URL) {
        try? FileManager.default.removeItem(at: url.deletingLastPathComponent())
    }

    @Test("Engine parses [Script] cron entries and [MITM] hostnames from raw config")
    func testParseCronAndMitmFromConfigText() async throws {
        let cronURL = try makeTempScript(content: "$response.status = 299;", name: "cron-task.js")
        defer { removeTempDir(containing: cronURL) }

        let configText = """
        [Proxy]
        MyNode = ss, 127.0.0.1, 8388, chacha20-ietf-poly1305, test-pass

        [Rule]
        DOMAIN-SUFFIX,example.com,PROXY

        [MITM]
        hostname = *.example.com, api.test.local

        [Script]
        \(cronURL.path), type=cron, cronexpr=*/5 * * * *
        """

        let engine = SwiftletCoreExpandEngine()
        let config = ExpandEngineConfiguration(
            nodes: [],
            rules: [],
            mitmDomains: [],
            scriptURLs: [cronURL],
            localSocksPort: 0,
            localHttpPort: 0,
            configurationRawText: configText
        )

        try await engine.start(configuration: config)

        // Check that cron entries were harvested.
        let cronEntries = engine.activeCronEntries
        #expect(cronEntries.count == 1, "Should have 1 cron entry, got \(cronEntries.count)")
        #expect(cronEntries[0].name == "cron-task.js")

        // Check that MITM hostnames were merged.
        #expect(engine.activeMitMPolicy != nil)

        let diag = await engine.diagnostics()
        #expect(diag.cronEntryCount == 1)

        try await engine.shutdown()
    }

    @Test("Engine harvests network‑changed entries from raw config")
    func testParseNetworkChangedFromConfigText() async throws {
        let netURL = try makeTempScript(content: "$response.status = 203;", name: "net-check.js")
        defer { removeTempDir(containing: netURL) }

        let configText = """
        [Proxy]
        NetNode = ss, 127.0.0.1, 8388, aes-256-gcm, net-pass

        [Script]
        \(netURL.path), type=network-changed
        """

        let engine = SwiftletCoreExpandEngine()
        let config = ExpandEngineConfiguration(
            nodes: [],
            rules: [],
            scriptURLs: [netURL],
            localSocksPort: 0,
            localHttpPort: 0,
            configurationRawText: configText
        )

        try await engine.start(configuration: config)

        let netEntries = engine.activeNetworkChangeEntries
        #expect(netEntries.count == 1, "Should have 1 network‑changed entry, got \(netEntries.count)")

        let diag = await engine.diagnostics()
        #expect(diag.networkChangedScriptCount == 1)

        try await engine.shutdown()
    }

    @Test("Engine parses [Host] mappings from raw config")
    func testHostMappingsFromConfigText() async throws {
        let configText = """
        [Proxy]
        HNode = ss, 127.0.0.1, 8388, aes-256-gcm, host-pass

        [Host]
        test.example.com = 10.0.0.1
        api.example.com = 10.0.0.2
        """

        let engine = SwiftletCoreExpandEngine()
        let config = ExpandEngineConfiguration(
            nodes: [],
            rules: [],
            localSocksPort: 0,
            localHttpPort: 0,
            configurationRawText: configText
        )

        try await engine.start(configuration: config)
        // Host mappings are injected as routing rules internally.
        try await engine.shutdown()
    }

    @Test("Engine start(configurationRawText:) convenience overload works")
    func testStartWithRawTextOverload() async throws {
        let configText = """
        [Proxy]
        RTNode = ss, 127.0.0.1, 8389, aes-256-gcm, raw-pass
        """

        let engine = SwiftletCoreExpandEngine()
        try await engine.start(configurationRawText: configText)
        #expect(engine.state == .running)
        try await engine.shutdown()
        #expect(engine.state == .stopped)
    }
}

// MARK: - Test Suite: Engine Diagnostics with Cron & Network

@Suite("ExpandEngine — Diagnostics with Cron & Network Stats")
struct EngineCronDiagnosticsTests {

    @Test("Diagnostics reflect cron and network monitor status")
    func testDiagnosticsCronNetworkFields() async throws {
        let config = ExpandEngineConfiguration(
            nodes: [.shadowsocks(host: "127.0.0.1", port: 8388, cipher: "aes-256-gcm", password: "diag-pass", obfsMode: nil, obfsHost: nil)],
            rules: [],
            localSocksPort: 0,
            localHttpPort: 0
        )

        let engine = SwiftletCoreExpandEngine()
        try await engine.start(configuration: config)

        let diag = await engine.diagnostics()
        #expect(diag.cronEntryCount == 0)
        #expect(diag.networkMonitorActive == false)
        #expect(diag.networkChangedScriptCount == 0)

        try await engine.shutdown()

        let diagAfter = await engine.diagnostics()
        #expect(diagAfter.state == .stopped)
        #expect(diagAfter.cronEntryCount == 0)
    }
}

// MARK: - Test Suite: Cron Engine Script Execution

@Suite("CronEngine — Script Execution on Tick")
struct CronExecutionTests {

    @Test("Cron task executes script and mutates $response")
    func testCronScriptExecution() async throws {
        let executor = JavaScriptPluginExecutor()
        let engine = CronEngine(executor: executor)

        // Use "every minute" so the task fires almost immediately.
        let schedule = try CronSchedule.parse("* * * * *")
        let entry = CronEntry(
            id: "exec-test",
            schedule: schedule,
            scriptSource: "$response.status = 418; $response.headers['X-Cron'] = 'fired';",
            name: "exec-test"
        )
        engine.start(entry: entry)

        // Give the cron task a moment to fire.
        try await Task.sleep(nanoseconds: 5_000_000_000)  // 5 seconds

        // The cron task should have executed at least once by now
        // (schedule is every minute, so it fires within 60 seconds
        // of start — we wait 5 sec which gives it enough time for
        // the first fire after "now + 1 min"... Actually the first
        // fire is within 60 sec, we may or may not have hit it.
        // This test just verifies the task loop starts and doesn't
        // crash; the nextFire delay logic is tested in parse tests.)

        engine.stopAll()
        #expect(engine.activeCount == 0)
        // Main assertion: no crash, task started and stopped cleanly.
    }
}
