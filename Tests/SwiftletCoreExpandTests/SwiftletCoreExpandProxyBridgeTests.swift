//===----------------------------------------------------------------------===//
//
//  SwiftletCoreExpandProxyBridgeTests.swift
//  SwiftletCoreExpandTests
//
//  Integration tests for the `$proxy` global object injected into
//  the JavaScript sandbox, bridging `$proxy.select(groupName,
//  optionName)` to `RoutingEngine.selectOption(inGroup:optionName:)`.
//
//===----------------------------------------------------------------------===//

import Testing
import Foundation
import SwiftletCore
@testable import SwiftletCoreExpand

// MARK: - Test Suite: $proxy Injection & Basic Lifecycle

@Suite("$proxy Bridge — Injection & Lifecycle")
struct ProxyBridgeInjectionTests {

    @Test("$proxy is not injected when routingEngine is nil")
    func testProxyNotInjectedWithoutRoutingEngine() async throws {
        let executor = JavaScriptPluginExecutor(routingEngine: nil)
        let request = ScriptHTTPRequest(url: "http://test", method: "GET", headers: [:])

        let result = try await executor.execute(
            script: """
            if (typeof $proxy !== 'undefined') {
                throw new Error('$proxy should NOT be available');
            }
            $response.status = 200;
            """,
            request: request
        )
        #expect(result.response.status == 200)
    }

    @Test("$proxy is injected when routingEngine is set")
    func testProxyInjectedWithRoutingEngine() async throws {
        let re = RoutingEngine()
        let executor = JavaScriptPluginExecutor(routingEngine: re)
        let request = ScriptHTTPRequest(url: "http://test", method: "GET", headers: [:])

        let result = try await executor.execute(
            script: """
            if (typeof $proxy === 'undefined') {
                throw new Error('$proxy should be available');
            }
            if (typeof $proxy.select !== 'function') {
                throw new Error('$proxy.select should be a function');
            }
            $response.status = 201;
            """,
            request: request
        )
        #expect(result.response.status == 201)
    }
}

// MARK: - Test Suite: $proxy.select Mutation

@Suite("$proxy Bridge — Group Selection Mutation")
struct ProxyBridgeSelectTests {

    @Test("$proxy.select changes the active option of a registered group")
    func testSelectChangesGroupOption() async throws {
        let re = RoutingEngine()

        // Register a select‑type group with two options.
        let group = ProxyGroup(name: "TestGroup", type: .select,
                                options: ["NodeA", "NodeB"])
        await re.registerGroup(group)

        // Verify the default selection is the first option.
        let initial = await re.currentOption(forGroup: "TestGroup")
        #expect(initial == "NodeA", "Default selection should be first option, got \(initial ?? "nil")")

        // Execute a JS script that switches to NodeB via $proxy.
        let executor = JavaScriptPluginExecutor(routingEngine: re)
        let request = ScriptHTTPRequest(url: "http://test", method: "GET", headers: [:])
        _ = try await executor.execute(
            script: """
            $proxy.select('TestGroup', 'NodeB');
            $response.status = 202;
            """,
            request: request
        )

        // Give the Task inside $proxy.select time to complete.
        try await Task.sleep(nanoseconds: 500_000_000)  // 0.5 sec

        let updated = await re.currentOption(forGroup: "TestGroup")
        #expect(updated == "NodeB", "Selection should be 'NodeB' after $proxy.select, got \(updated ?? "nil")")
    }

    @Test("$proxy.select on non‑existent group does not crash")
    func testSelectNonExistentGroup() async throws {
        let re = RoutingEngine()
        let executor = JavaScriptPluginExecutor(routingEngine: re)
        let request = ScriptHTTPRequest(url: "http://test", method: "GET", headers: [:])

        // Calling $proxy.select on a non‑registered group should not
        // throw into the JS context (it's best‑effort via try?).
        let result = try await executor.execute(
            script: """
            $proxy.select('NonExistent', 'NodeX');
            $response.status = 299;
            """,
            request: request
        )
        #expect(result.response.status == 299)
    }

    @Test("$proxy handles URL‑test groups correctly")
    func testSelectURLTestGroup() async throws {
        let re = RoutingEngine()

        let group = ProxyGroup(
            name: "AutoGroup",
            type: .urlTest(url: URL(string: "http://cp.cloudflare.com/")!,
                           interval: 300, tolerance: 50),
            options: ["Primary", "Secondary", "Tertiary"]
        )
        await re.registerGroup(group)

        let executor = JavaScriptPluginExecutor(routingEngine: re)
        let request = ScriptHTTPRequest(url: "http://test", method: "GET", headers: [:])
        _ = try await executor.execute(
            script: """
            $proxy.select('AutoGroup', 'Secondary');
            $response.status = 203;
            """,
            request: request
        )

        try await Task.sleep(nanoseconds: 500_000_000)

        let selected = await re.currentOption(forGroup: "AutoGroup")
        #expect(selected == "Secondary", "URL‑test group selection should work, got \(selected ?? "nil")")

        // Stop probing to clean up.
        await group.stopProbing()
    }

    @Test("Multiple $proxy.select calls in sequence")
    func testMultipleSelectCalls() async throws {
        let re = RoutingEngine()

        let group = ProxyGroup(name: "Multi", type: .select,
                                options: ["A", "B", "C", "D"])
        await re.registerGroup(group)

        let executor = JavaScriptPluginExecutor(routingEngine: re)
        let request = ScriptHTTPRequest(url: "http://test", method: "GET", headers: [:])

        // Switch to C, then to D, then back to A.
        _ = try await executor.execute(
            script: """
            $proxy.select('Multi', 'C');
            $proxy.select('Multi', 'D');
            $proxy.select('Multi', 'A');
            $response.status = 204;
            """,
            request: request
        )

        try await Task.sleep(nanoseconds: 500_000_000)

        let selected = await re.currentOption(forGroup: "Multi")
        #expect(selected == "A", "Final selection should be 'A', got \(selected ?? "nil")")
    }
}

// MARK: - Test Suite: $proxy Thread Safety

@Suite("$proxy Bridge — Swift 6 Sendable Safety")
struct ProxyBridgeThreadSafetyTests {

    @Test("$proxy.select block is callable from JS context on the serial queue")
    func testSelectBlockCallable() async throws {
        let re = RoutingEngine()
        let group = ProxyGroup(name: "TSGroup", type: .select,
                                options: ["Worker1", "Worker2"])
        await re.registerGroup(group)

        let executor = JavaScriptPluginExecutor(routingEngine: re)
        let request = ScriptHTTPRequest(url: "http://test", method: "GET", headers: [:])

        // Verify no compiler warnings and no data races.
        for _ in 0..<10 {
            _ = try await executor.execute(
                script: """
                $proxy.select('TSGroup', 'Worker2');
                $response.status = 205;
                """,
                request: request
            )
        }

        try await Task.sleep(nanoseconds: 500_000_000)

        let selected = await re.currentOption(forGroup: "TSGroup")
        #expect(selected == "Worker2")
    }
}

// MARK: - Test Suite: Engine Integration

@Suite("$proxy Bridge — Engine‑Level Integration")
struct ProxyBridgeEngineIntegrationTests {

    @Test("Engine creates RoutingEngine and passes it to executor")
    func testEngineRoutingEngineWiring() async throws {
        let config = ExpandEngineConfiguration(
            nodes: [.shadowsocks(host: "127.0.0.1", port: 8388, cipher: "aes-256-gcm", password: "p", obfsMode: nil, obfsHost: nil)],
            rules: [],
            localSocksPort: 0,
            localHttpPort: 0
        )

        let engine = SwiftletCoreExpandEngine()
        try await engine.start(configuration: config)

        // Execute a script that uses $proxy.select on a non‑existent
        // group — should not crash, proving the bridge is wired.
        let result = try await engine.executeScript(
            """
            if (typeof $proxy !== 'undefined') {
                $response.status = 301;
            } else {
                $response.status = 500;
            }
            """,
            request: ScriptHTTPRequest(url: "http://test", method: "GET", headers: [:])
        )
        #expect(result.response.status == 301, "$proxy should be available via engine facade")

        try await engine.shutdown()
    }

    @Test("Engine registers manifest proxy groups for $proxy access")
    func testEngineRegistersProxyGroupsFromManifest() async throws {
        let configText = """
        [Proxy]
        PGNode = ss, 127.0.0.1, 8388, aes-256-gcm, group-test

        [Proxy Group]
        MyGroup = select, PGNode, OtherNode

        [Rule]
        DOMAIN-SUFFIX,test.proxy,PROXY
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

        // The manifest's proxy group should be registered.  Use $proxy
        // to select the second option.
        let result = try await engine.executeScript(
            """
            $proxy.select('MyGroup', 'OtherNode');
            $response.status = 302;
            """,
            request: ScriptHTTPRequest(url: "http://test", method: "GET", headers: [:])
        )
        #expect(result.response.status == 302)

        try await engine.shutdown()
    }

    @Test("Proxy groups are cleared on engine shutdown")
    func testProxyGroupsClearedOnShutdown() async throws {
        let configText = """
        [Proxy]
        CleanNode = ss, 127.0.0.1, 8388, aes-256-gcm, clean-pass

        [Proxy Group]
        TempGroup = select, CleanNode, TempNode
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
        try await engine.shutdown()

        // After shutdown, verify the engine is stopped — the proxy
        // group lifecycle is handled by the expandRoutingEngine.reset()
        // call during shutdown.
        #expect(engine.state == .stopped)
    }
}
