//===----------------------------------------------------------------------===//
//
//  SwiftletCoreExpandEngineTests.swift
//  SwiftletCoreExpandTests
//
//  Comprehensive end‑to‑end integration tests for the cross‑package
//  monolithic grand orchestrator:
//
//    1. Engine initialisation and state transitions.
//    2. Root CA generation and PEM export via the engine facade.
//    3. JS script pre‑loading, syntax validation, and checksumming.
//    4. MitM domain policy activation.
//    5. Full start → diagnostics → shutdown lifecycle (zero‑leak).
//    6. Error cases: double‑start, shutdown‑when‑idle, invalid config.
//
//===----------------------------------------------------------------------===//

import Testing
import Foundation
@preconcurrency import Security
@preconcurrency import NIOCore
@preconcurrency import NIOPosix
@testable import SwiftletCoreExpand

// MARK: - Test Suite: Engine Lifecycle

@Suite("SwiftletCoreExpandEngine — Lifecycle & State Management")
struct EngineLifecycleTests {

    @Test("Engine initialises in idle state")
    func testInitialState() {
        let engine = SwiftletCoreExpandEngine()
        #expect(engine.state == .idle)
        #expect(engine.localSocksPort == 0)
        #expect(engine.localHttpPort == 0)
        #expect(engine.loadedScripts.isEmpty)
        #expect(engine.activeMitMPolicy == nil)
    }

    @Test("Engine starts with minimal configuration and transitions to running")
    func testStartMinimalConfiguration() async throws {
        let engine = SwiftletCoreExpandEngine()
        let config = ExpandEngineConfiguration(
            nodes: [
                .shadowsocks(
                    host: "127.0.0.1", port: 8388,
                    cipher: "chacha20-ietf-poly1305",
                    password: "test-secret",
                    obfsMode: nil, obfsHost: nil
                )
            ],
            rules: [.domainSuffix("test.local", decision: .proxy)],
            mitmDomains: [],
            scriptURLs: [],
            localSocksPort: 0,
            localHttpPort: 0,
            rootCAAlgorithm: .ecdsaP256
        )

        try await engine.start(configuration: config)

        #expect(engine.state == .running)
        #expect(engine.loadedScripts.isEmpty)

        // Verify Root CA was generated.
        let pem = await engine.rootCAPEMString()
        #expect(pem != nil)
        #expect(pem!.hasPrefix("-----BEGIN CERTIFICATE-----"))

        try await engine.shutdown()
        #expect(engine.state == .stopped)
    }

    @Test("Engine shuts down gracefully and returns to stopped state")
    func testShutdownTransitionsToStopped() async throws {
        let engine = SwiftletCoreExpandEngine()
        let config = ExpandEngineConfiguration(
            nodes: [
                .shadowsocks(
                    host: "127.0.0.1", port: 8388,
                    cipher: "aes-256-gcm", password: "pwd",
                    obfsMode: nil, obfsHost: nil
                )
            ],
            rules: [.domainSuffix("example.com", decision: .proxy)],
            localSocksPort: 0,
            localHttpPort: 0
        )

        try await engine.start(configuration: config)
        #expect(engine.state == .running)

        try await engine.shutdown()
        #expect(engine.state == .stopped)
        #expect(engine.localSocksPort == 0)
        #expect(engine.localHttpPort == 0)
    }

    @Test("Double start throws alreadyRunning error")
    func testDoubleStartThrows() async throws {
        let engine = SwiftletCoreExpandEngine()
        let config = ExpandEngineConfiguration(
            nodes: [
                .shadowsocks(
                    host: "127.0.0.1", port: 8388,
                    cipher: "chacha20-ietf-poly1305", password: "pwd",
                    obfsMode: nil, obfsHost: nil
                )
            ],
            rules: [],
            localSocksPort: 0,
            localHttpPort: 0
        )

        try await engine.start(configuration: config)
        #expect(engine.state == .running)

        do {
            try await engine.start(configuration: config)
            #expect(Bool(false), "Second start should have thrown")
        } catch let error as ExpandEngineError {
            guard case .alreadyRunning = error else {
                #expect(Bool(false), "Expected .alreadyRunning, got \(error)"); return
            }
        } catch {
            #expect(Bool(false), "Unexpected error: \(error)")
        }

        try await engine.shutdown()
    }

    @Test("Shutdown when idle throws notRunning error")
    func testShutdownWhenIdleThrows() async {
        let engine = SwiftletCoreExpandEngine()
        #expect(engine.state == .idle)

        do {
            try await engine.shutdown()
            #expect(Bool(false), "Should have thrown")
        } catch let error as ExpandEngineError {
            guard case .notRunning = error else {
                #expect(Bool(false), "Expected .notRunning, got \(error)"); return
            }
        } catch {
            #expect(Bool(false), "Unexpected error: \(error)")
        }
    }

    @Test("Start → shutdown → start cycle works (reusability)")
    func testStartStopRestartCycle() async throws {
        let engine = SwiftletCoreExpandEngine()
        let config = ExpandEngineConfiguration(
            nodes: [
                .shadowsocks(
                    host: "127.0.0.1", port: 8388,
                    cipher: "aes-128-gcm", password: "reusable",
                    obfsMode: nil, obfsHost: nil
                )
            ],
            rules: [.domainSuffix("cycle.test", decision: .proxy)],
            localSocksPort: 0,
            localHttpPort: 0
        )

        // First cycle.
        try await engine.start(configuration: config)
        #expect(engine.state == .running)
        try await engine.shutdown()
        #expect(engine.state == .stopped)

        // Second cycle — should work cleanly.
        try await engine.start(configuration: config)
        #expect(engine.state == .running)
        try await engine.shutdown()
        #expect(engine.state == .stopped)
    }
}

// MARK: - Test Suite: Root CA & Certificate Management

@Suite("SwiftletCoreExpandEngine — Root CA & Certificate Management")
struct EngineCertificateTests {

    @Test("Engine generates Root CA on start with ECDSA P‑256")
    func testRootCAGenerationECDSA() async throws {
        let engine = SwiftletCoreExpandEngine()
        let config = ExpandEngineConfiguration(
            nodes: [
                .shadowsocks(
                    host: "127.0.0.1", port: 8388,
                    cipher: "aes-256-gcm", password: "ca-test",
                    obfsMode: nil, obfsHost: nil
                )
            ],
            rules: [],
            localSocksPort: 0,
            localHttpPort: 0,
            rootCAAlgorithm: .ecdsaP256
        )

        try await engine.start(configuration: config)

        let pem = await engine.rootCAPEMString()
        #expect(pem != nil)
        #expect(pem!.contains("BEGIN CERTIFICATE"))
        #expect(pem!.contains("END CERTIFICATE"))

        // Verify the PEM decodes to a valid certificate.
        let cleaned = pem!
            .replacingOccurrences(of: "-----BEGIN CERTIFICATE-----", with: "")
            .replacingOccurrences(of: "-----END CERTIFICATE-----", with: "")
            .replacingOccurrences(of: "\r", with: "")
            .replacingOccurrences(of: "\n", with: "")
            .trimmingCharacters(in: .whitespaces)
        let cert = SecCertificateCreateWithData(nil, Data(base64Encoded: cleaned)! as CFData)
        #expect(cert != nil)

        var cn: CFString?
        SecCertificateCopyCommonName(cert!, &cn)
        #expect(cn as String? == "Swiftlet MitM Root CA")

        try await engine.shutdown()
    }

    @Test("Engine generates Root CA with RSA 2048")
    func testRootCAGenerationRSA() async throws {
        let engine = SwiftletCoreExpandEngine()
        let config = ExpandEngineConfiguration(
            nodes: [
                .shadowsocks(
                    host: "127.0.0.1", port: 8388,
                    cipher: "aes-256-gcm", password: "rsa-test",
                    obfsMode: nil, obfsHost: nil
                )
            ],
            rules: [],
            localSocksPort: 0,
            localHttpPort: 0,
            rootCAAlgorithm: .rsa2048
        )

        try await engine.start(configuration: config)
        let pem = await engine.rootCAPEMString()
        #expect(pem != nil)
        #expect(pem!.hasPrefix("-----BEGIN CERTIFICATE-----"))
        try await engine.shutdown()
    }

    @Test("Engine can mint host certificates via impersonateSpec")
    func testImpersonateSpec() async throws {
        let engine = SwiftletCoreExpandEngine()
        let config = ExpandEngineConfiguration(
            nodes: [
                .shadowsocks(
                    host: "127.0.0.1", port: 8388,
                    cipher: "aes-256-gcm", password: "imp-test",
                    obfsMode: nil, obfsHost: nil
                )
            ],
            rules: [],
            localSocksPort: 0,
            localHttpPort: 0
        )

        try await engine.start(configuration: config)

        let (_, cert) = try await engine.impersonateSpec(for: "api.example.com")
        var cn: CFString?
        SecCertificateCopyCommonName(cert, &cn)
        #expect(cn as String? == "api.example.com")

        try await engine.shutdown()
    }
}

// MARK: - Test Suite: Script Pre‑loading

@Suite("SwiftletCoreExpandEngine — Script Pre‑loading & Validation")
struct EngineScriptTests {

    /// Creates a temporary JS file and returns its URL.
    private func makeTempScript(content: String, name: String = "test-plugin.js") throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("SwiftletCoreExpandTests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let url = dir.appendingPathComponent(name)
        try content.write(to: url, atomically: true, encoding: .utf8)
        return url
    }

    /// Cleans up a temporary script directory.
    private func removeTempDir(containing url: URL) {
        try? FileManager.default.removeItem(
            at: url.deletingLastPathComponent()
        )
    }

    @Test("Engine pre‑loads and validates a well‑formed JS script")
    func testPreloadValidScript() async throws {
        let url = try makeTempScript(content: """
            $response.status = 418;
            $response.headers['X-Validated'] = 'yes';
            """)

        defer { removeTempDir(containing: url) }

        let engine = SwiftletCoreExpandEngine()
        let config = ExpandEngineConfiguration(
            nodes: [
                .shadowsocks(
                    host: "127.0.0.1", port: 8388,
                    cipher: "aes-256-gcm", password: "script-test",
                    obfsMode: nil, obfsHost: nil
                )
            ],
            rules: [],
            scriptURLs: [url],
            localSocksPort: 0,
            localHttpPort: 0
        )

        try await engine.start(configuration: config)

        let manifest = engine.loadedScripts
        #expect(manifest.count == 1)
        #expect(manifest[0].url == url)
        #expect(manifest[0].isValid == true)
        #expect(manifest[0].validationError == nil)
        #expect(!manifest[0].checksum.isEmpty)
        #expect(manifest[0].source.contains("$response.status = 418"))

        try await engine.shutdown()
    }

    @Test("Engine pre‑load flags a syntactically invalid JS script")
    func testPreloadInvalidScript() async throws {
        let url = try makeTempScript(content: """
            this is not valid JavaScript @@@@ {{{{
            """)

        defer { removeTempDir(containing: url) }

        let engine = SwiftletCoreExpandEngine()
        let config = ExpandEngineConfiguration(
            nodes: [
                .shadowsocks(
                    host: "127.0.0.1", port: 8388,
                    cipher: "aes-256-gcm", password: "invalid-script",
                    obfsMode: nil, obfsHost: nil
                )
            ],
            rules: [],
            scriptURLs: [url],
            localSocksPort: 0,
            localHttpPort: 0
        )

        try await engine.start(configuration: config)

        let manifest = engine.loadedScripts
        #expect(manifest.count == 1)
        #expect(manifest[0].isValid == false)
        #expect(manifest[0].validationError != nil)

        try await engine.shutdown()
    }

    @Test("Engine pre‑loads multiple scripts and reports correct counts")
    func testPreloadMultipleScripts() async throws {
        let url1 = try makeTempScript(
            content: "$response.status = 201;",
            name: "plugin-a.js"
        )
        let url2 = try makeTempScript(
            content: "$response.headers['X-B'] = 'ok';",
            name: "plugin-b.js"
        )

        defer {
            removeTempDir(containing: url1)
            removeTempDir(containing: url2)
        }

        let engine = SwiftletCoreExpandEngine()
        let config = ExpandEngineConfiguration(
            nodes: [
                .shadowsocks(
                    host: "127.0.0.1", port: 8388,
                    cipher: "aes-256-gcm", password: "multi-script",
                    obfsMode: nil, obfsHost: nil
                )
            ],
            rules: [],
            scriptURLs: [url1, url2],
            localSocksPort: 0,
            localHttpPort: 0
        )

        try await engine.start(configuration: config)

        let manifest = engine.loadedScripts
        #expect(manifest.count == 2)
        #expect(manifest.filter(\.isValid).count == 2)

        try await engine.shutdown()
    }

    @Test("Engine throws when script URL points to non‑existent file")
    func testPreloadMissingFileThrows() async throws {
        let nonExistent = URL(fileURLWithPath: "/tmp/non-existent-plugin-\(UUID().uuidString).js")
        let engine = SwiftletCoreExpandEngine()
        let config = ExpandEngineConfiguration(
            nodes: [
                .shadowsocks(
                    host: "127.0.0.1", port: 8388,
                    cipher: "aes-256-gcm", password: "missing",
                    obfsMode: nil, obfsHost: nil
                )
            ],
            rules: [],
            scriptURLs: [nonExistent],
            localSocksPort: 0,
            localHttpPort: 0
        )

        do {
            try await engine.start(configuration: config)
            #expect(Bool(false), "Should have thrown")
        } catch let error as ExpandEngineError {
            guard case .scriptPreloadFailed(let u, _) = error else {
                #expect(Bool(false), "Wrong error variant: \(error)"); return
            }
            #expect(u == nonExistent)
        }
    }
}

// MARK: - Test Suite: MitM Policy & Diagnostics

@Suite("SwiftletCoreExpandEngine — MitM Policy & Diagnostics")
struct EngineMitMPolicyTests {

    @Test("Engine activates MitM policy when domains are configured")
    func testMitMPolicyActivation() async throws {
        let engine = SwiftletCoreExpandEngine()
        let config = ExpandEngineConfiguration(
            nodes: [
                .shadowsocks(
                    host: "127.0.0.1", port: 8388,
                    cipher: "aes-256-gcm", password: "mitm-test",
                    obfsMode: nil, obfsHost: nil
                )
            ],
            rules: [],
            mitmDomains: ["*.example.com", "api.test.local"],
            localSocksPort: 0,
            localHttpPort: 0
        )

        try await engine.start(configuration: config)

        // Policy should be active.
        #expect(engine.activeMitMPolicy != nil)

        // Verify the policy matches configured domains.
        if let policy = engine.activeMitMPolicy as? PatternMitMPolicy {
            let action = await policy.shouldIntercept(host: "sub.example.com")
            guard case .intercept = action else {
                #expect(Bool(false), "*.example.com should intercept sub.example.com"); return
            }
        }

        try await engine.shutdown()

        // Policy should be cleared after shutdown.
        #expect(engine.activeMitMPolicy == nil)
    }

    @Test("Engine with empty MitM domains has no active policy")
    func testNoMitMPolicyWhenEmpty() async throws {
        let engine = SwiftletCoreExpandEngine()
        let config = ExpandEngineConfiguration(
            nodes: [
                .shadowsocks(
                    host: "127.0.0.1", port: 8388,
                    cipher: "aes-256-gcm", password: "no-mitm",
                    obfsMode: nil, obfsHost: nil
                )
            ],
            rules: [],
            mitmDomains: [],
            localSocksPort: 0,
            localHttpPort: 0
        )

        try await engine.start(configuration: config)
        #expect(engine.activeMitMPolicy == nil)
        try await engine.shutdown()
    }

    @Test("Diagnostics snapshot contains correct engine state")
    func testDiagnosticsSnapshot() async throws {
        let engine = SwiftletCoreExpandEngine()
        let config = ExpandEngineConfiguration(
            nodes: [
                .shadowsocks(
                    host: "127.0.0.1", port: 8388,
                    cipher: "aes-256-gcm", password: "diag-test",
                    obfsMode: nil, obfsHost: nil
                )
            ],
            rules: [.domainSuffix("diag.local", decision: .proxy)],
            mitmDomains: ["*.diag.local"],
            localSocksPort: 0,
            localHttpPort: 0
        )

        try await engine.start(configuration: config)

        let diag = await engine.diagnostics()
        #expect(diag.state == .running)
        #expect(diag.mitmDomainCount == 1)
        #expect(diag.scriptCount == 0)
        #expect(diag.validScriptCount == 0)
        #expect(diag.rootCAPEMPreview != nil)

        try await engine.shutdown()

        let diagAfter = await engine.diagnostics()
        #expect(diagAfter.state == .stopped)
    }
}

// MARK: - Test Suite: Engine Execute Script

@Suite("SwiftletCoreExpandEngine — Execute Script via Engine Facade")
struct EngineExecuteScriptTests {

    @Test("Engine can execute a mutation script through the facade")
    func testExecuteScriptViaEngine() async throws {
        let engine = SwiftletCoreExpandEngine()
        let config = ExpandEngineConfiguration(
            nodes: [
                .shadowsocks(
                    host: "127.0.0.1", port: 8388,
                    cipher: "aes-256-gcm", password: "exec-test",
                    obfsMode: nil, obfsHost: nil
                )
            ],
            rules: [],
            localSocksPort: 0,
            localHttpPort: 0
        )

        try await engine.start(configuration: config)

        let result = try await engine.executeScript(
            """
            $response.status = 302;
            $response.headers['Location'] = 'https://redirect.example.com';
            $response.body = 'redirecting';
            """,
            request: ScriptHTTPRequest(
                url: "https://example.com/old",
                method: "GET", headers: [:]
            )
        )

        #expect(result.response.status == 302)
        #expect(result.response.headers["Location"] == "https://redirect.example.com")
        #expect(result.response.body == "redirecting")

        try await engine.shutdown()
    }
}

// MARK: - Test Suite: Configuration Validation

@Suite("SwiftletCoreExpandEngine — Configuration Validation")
struct EngineConfigurationTests {

    @Test("Empty configuration throws manifest validation error")
    func testEmptyConfigurationThrows() async {
        let engine = SwiftletCoreExpandEngine()
        let config = ExpandEngineConfiguration(
            nodes: [],
            rules: [],
            mitmDomains: [],
            scriptURLs: [],
            localSocksPort: 0,
            localHttpPort: 0
        )

        do {
            try await engine.start(configuration: config)
            #expect(Bool(false), "Should have thrown")
        } catch let error as ExpandEngineError {
            guard case .manifestValidationFailed = error else {
                #expect(Bool(false), "Wrong error: \(error)"); return
            }
        } catch {
            #expect(Bool(false), "Unexpected error: \(error)")
        }
    }

    @Test("Valid configuration with only MitM domains (no proxy nodes) starts successfully")
    func testMitMOnlyConfiguration() async throws {
        let engine = SwiftletCoreExpandEngine()
        let config = ExpandEngineConfiguration(
            nodes: [],
            rules: [],
            mitmDomains: ["example.com"],
            scriptURLs: [],
            localSocksPort: 0,
            localHttpPort: 0
        )

        // Should succeed — MitM domains alone satisfy the manifest check.
        try await engine.start(configuration: config)
        #expect(engine.state == .running)
        #expect(engine.activeMitMPolicy != nil)
        try await engine.shutdown()
    }

    @Test("Valid configuration with only script URLs (no proxy nodes) starts successfully")
    func testScriptsOnlyConfiguration() async throws {
        let url = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("only-script-\(UUID().uuidString).js")
        try "$response.status = 299;".write(to: url, atomically: true, encoding: .utf8)
        defer { try? FileManager.default.removeItem(at: url) }

        let engine = SwiftletCoreExpandEngine()
        let config = ExpandEngineConfiguration(
            nodes: [],
            rules: [],
            mitmDomains: [],
            scriptURLs: [url],
            localSocksPort: 0,
            localHttpPort: 0
        )

        try await engine.start(configuration: config)
        #expect(engine.state == .running)
        #expect(engine.loadedScripts.count == 1)
        try await engine.shutdown()
    }
}
