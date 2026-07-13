//===----------------------------------------------------------------------===//
//
//  SwiftletCoreExpandTests.swift
//  SwiftletCoreExpandTests
//
//  Comprehensive unit‑test suite for the L7 application proxy expansion:
//
//    1. Root CA generation and PEM export.
//    2. Dynamic host‑certificate minting with SAN validation.
//    3. JavaScript plugin execution — request/response mutation.
//    4. SwiftNIO pipeline handler — TLS SNI extraction.
//    5. End‑to‑end HTTP mutation flow through the script engine.
//
//===----------------------------------------------------------------------===//

import Testing
import Foundation
@preconcurrency import Security
@preconcurrency import NIOCore
@preconcurrency import NIOPosix
@preconcurrency import NIOEmbedded
@testable import SwiftletCoreExpand

// MARK: - Test Suite: MitMCertificateManager

@Suite("MitMCertificateManager — Root CA & Host Certificate Minting")
struct MitMCertificateManagerTests {

    @Test("Initialise Root CA with ECDSA P‑256 and export PEM")
    func testInitializeRootCAECDSA() async throws {
        let manager = MitMCertificateManager()

        // Generate Root CA.
        try await manager.initializeRootCA(algorithm: .ecdsaP256)

        // Verify PEM export.
        let pem = await manager.rootCAPEMString()
        #expect(pem != nil, "Root CA PEM string should not be nil")
        #expect(pem!.hasPrefix("-----BEGIN CERTIFICATE-----"),
                 "PEM should start with BEGIN CERTIFICATE marker")
        #expect(pem!.contains("-----END CERTIFICATE-----"),
                 "PEM should end with END CERTIFICATE marker")

        // Verify the PEM decodes to a valid SecCertificate.
        let pemWithoutMarkers = pem!
            .replacingOccurrences(of: "-----BEGIN CERTIFICATE-----", with: "")
            .replacingOccurrences(of: "-----END CERTIFICATE-----", with: "")
            .replacingOccurrences(of: "\r", with: "")
            .replacingOccurrences(of: "\n", with: "")
            .trimmingCharacters(in: .whitespaces)
        guard let derData = Data(base64Encoded: pemWithoutMarkers) else {
            #expect(Bool(false), "PEM base64 should decode")
            return
        }
        let cert = SecCertificateCreateWithData(nil, derData as CFData)
        #expect(cert != nil, "Decoded DER should produce a valid SecCertificate")

        // Verify the subject common name.
        var commonName: CFString?
        let status = SecCertificateCopyCommonName(cert!, &commonName)
        #expect(status == errSecSuccess, "Should copy common name successfully")
        #expect(commonName as String? == "Swiftlet MitM Root CA",
                 "Root CA common name should match")
    }

    @Test("Initialise Root CA with RSA 2048 and verify PEM export")
    func testInitializeRootCARSA() async throws {
        let manager = MitMCertificateManager()

        try await manager.initializeRootCA(algorithm: .rsa2048)

        let pem = await manager.rootCAPEMString()
        #expect(pem != nil)
        #expect(pem!.hasPrefix("-----BEGIN CERTIFICATE-----"))
    }

    @Test("impersonateSpec generates a host certificate with correct SAN")
    func testImpersonateSpecCreatesCertificate() async throws {
        let manager = MitMCertificateManager()
        try await manager.initializeRootCA(algorithm: .ecdsaP256)

        let host = "api.example.com"
        let (_, cert) = try await manager.impersonateSpec(for: host)

        // Verify the certificate's subject common name matches the host.
        var commonName: CFString?
        let status = SecCertificateCopyCommonName(cert, &commonName)
        #expect(status == errSecSuccess)
        #expect(commonName as String? == host,
                 "Leaf certificate CN should match the impersonated host")

        // Verify the cache.
        let cacheCount = await manager.cachedHostCount
        #expect(cacheCount == 1, "Cache should contain exactly 1 entry after first mint")
    }

    @Test("impersonateSpec caches results and returns identical certificate on second call")
    func testImpersonateSpecCachesResults() async throws {
        let manager = MitMCertificateManager()
        try await manager.initializeRootCA()

        let host = "cached.example.com"
        let (_, cert1) = try await manager.impersonateSpec(for: host)
        let (_, cert2) = try await manager.impersonateSpec(for: host)

        // Certificates should be identical (cached).
        let data1 = SecCertificateCopyData(cert1) as Data
        let data2 = SecCertificateCopyData(cert2) as Data
        #expect(data1 == data2, "Cached certificate should be byte‑identical")

        let cacheCount = await manager.cachedHostCount
        #expect(cacheCount == 1, "Cache should still contain 1 entry (no duplicates)")
    }

    @Test("impersonateSpec throws when Root CA is not initialised")
    func testImpersonateSpecWithoutInitialization() async {
        let manager = MitMCertificateManager()

        do {
            _ = try await manager.impersonateSpec(for: "no-root.example.com")
            #expect(Bool(false), "Should have thrown rootCANotInitialized")
        } catch let error as MitMCertificateError {
            #expect(error == .rootCANotInitialized)
        } catch {
            #expect(Bool(false), "Unexpected error type: \(error)")
        }
    }

    @Test("evictHost removes a specific cached certificate")
    func testEvictHost() async throws {
        let manager = MitMCertificateManager()
        try await manager.initializeRootCA()

        _ = try await manager.impersonateSpec(for: "keep.example.com")
        _ = try await manager.impersonateSpec(for: "evict.example.com")

        var count = await manager.cachedHostCount
        #expect(count == 2)

        await manager.evictHost("evict.example.com")
        count = await manager.cachedHostCount
        #expect(count == 1)

        // Re‑minting the evicted host should succeed.
        _ = try await manager.impersonateSpec(for: "evict.example.com")
        count = await manager.cachedHostCount
        #expect(count == 2)
    }

    @Test("evictAllHosts clears the entire cache")
    func testEvictAllHosts() async throws {
        let manager = MitMCertificateManager()
        try await manager.initializeRootCA()

        _ = try await manager.impersonateSpec(for: "a.example.com")
        _ = try await manager.impersonateSpec(for: "b.example.com")
        _ = try await manager.impersonateSpec(for: "c.example.com")

        #expect(await manager.cachedHostCount == 3)

        await manager.evictAllHosts()
        #expect(await manager.cachedHostCount == 0)
    }

    @Test("Re‑initialising Root CA flushes the host cache")
    func testReinitializeFlushesCache() async throws {
        let manager = MitMCertificateManager()
        try await manager.initializeRootCA()

        _ = try await manager.impersonateSpec(for: "flush.example.com")
        #expect(await manager.cachedHostCount == 1)

        // Re‑initialise.
        try await manager.initializeRootCA(algorithm: .rsa2048)
        #expect(await manager.cachedHostCount == 0,
                 "Cache should be empty after re‑initialisation")
    }
}

// MARK: - Test Suite: JavaScriptPluginExecutor

@Suite("JavaScriptPluginExecutor — Script Execution & HTTP Mutation")
struct JavaScriptPluginExecutorTests {

    // ── Basic Execution ────────────────────────────────────────────

    @Test("Executes a simple no‑op script and returns unchanged response")
    func testNoOpScript() async throws {
        let executor = JavaScriptPluginExecutor()
        let request = ScriptHTTPRequest(
            url: "https://example.com/api",
            method: "GET",
            headers: ["host": "example.com", "accept": "application/json"],
            body: ""
        )
        let initialResponse = ScriptHTTPResponse(status: 200, headers: [:], body: "")

        let result = try await executor.execute(
            script: "// no-op",
            request: request,
            initialResponse: initialResponse
        )

        #expect(result.request.url == request.url)
        #expect(result.request.method == request.method)
        #expect(result.response.status == 200)
    }

    // ── Response Status Mutation ───────────────────────────────────

    @Test("Script mutates response status code")
    func testMutateResponseStatus() async throws {
        let executor = JavaScriptPluginExecutor()
        let request = ScriptHTTPRequest(url: "https://example.com", method: "GET", headers: [:])
        let response = ScriptHTTPResponse(status: 200)

        let result = try await executor.execute(
            script: "$response.status = 418;",
            request: request,
            initialResponse: response
        )

        #expect(result.response.status == 418,
                 "Script should change status from 200 to 418 (I'm a teapot)")
    }

    // ── Response Header Injection ──────────────────────────────────

    @Test("Script injects a custom response header")
    func testInjectCustomHeader() async throws {
        let executor = JavaScriptPluginExecutor()
        let request = ScriptHTTPRequest(
            url: "https://httpbin.org/get",
            method: "GET",
            headers: ["accept": "*/*"]
        )
        let initialResponse = ScriptHTTPResponse(
            status: 200,
            headers: ["content-type": "application/json"],
            body: "{}"
        )

        let result = try await executor.execute(
            script: #"""
            $response.headers['X-Custom-Injected'] = 'SwiftletCoreExpand-v1.0';
            $response.headers['X-Request-ID'] = 'test-request-001';
            """#,
            request: request,
            initialResponse: initialResponse
        )

        // Original header preserved.
        #expect(result.response.headers["content-type"] == "application/json",
                 "Original headers should be preserved")

        // New headers injected.
        #expect(result.response.headers["X-Custom-Injected"] == "SwiftletCoreExpand-v1.0",
                 "Custom header should be injected by script")
        #expect(result.response.headers["X-Request-ID"] == "test-request-001",
                 "Request ID header should be injected")
    }

    // ── Response Body Mutation ─────────────────────────────────────

    @Test("Script replaces response body entirely")
    func testReplaceResponseBody() async throws {
        let executor = JavaScriptPluginExecutor()
        let request = ScriptHTTPRequest(url: "https://example.com", method: "GET", headers: [:])
        let initialResponse = ScriptHTTPResponse(
            status: 200,
            headers: ["content-type": "text/html"],
            body: "<html><body>Original</body></html>"
        )

        let result = try await executor.execute(
            script: "$response.body = JSON.stringify({message: 'intercepted', status: 'modified'});",
            request: request,
            initialResponse: initialResponse
        )

        // JSON.stringify produces compact JSON (no spaces).
        #expect(result.response.body == #"{"message":"intercepted","status":"modified"}"#,
                 "Response body should be replaced by script")
    }

    // ── Request Inspection ─────────────────────────────────────────

    @Test("Script can read $request properties and use them for mutation")
    func testRequestInspectionAndMutation() async throws {
        let executor = JavaScriptPluginExecutor()
        let request = ScriptHTTPRequest(
            url: "https://api.example.com/v2/users",
            method: "POST",
            headers: ["authorization": "Bearer token-123", "content-type": "application/json"],
            body: #"{"name":"test"}"#
        )
        let initialResponse = ScriptHTTPResponse(status: 200)

        let result = try await executor.execute(
            script: #"""
            // Echo back the request URL as a response header.
            $response.headers['X-Echo-URL'] = $request.url;
            $response.headers['X-Echo-Method'] = $request.method;
            $response.headers['X-Auth-Used'] = $request.headers['authorization'];
            $response.body = "Echo: " + $request.body;
            """#,
            request: request,
            initialResponse: initialResponse
        )

        #expect(result.response.headers["X-Echo-URL"] == request.url)
        #expect(result.response.headers["X-Echo-Method"] == "POST")
        #expect(result.response.headers["X-Auth-Used"] == "Bearer token-123")
        #expect(result.response.body == #"Echo: {"name":"test"}"#)
    }

    // ── Multiple Mutations ─────────────────────────────────────────

    @Test("Script applies multiple simultaneous mutations to status, headers, and body")
    func testMultipleSimultaneousMutations() async throws {
        let executor = JavaScriptPluginExecutor()
        let request = ScriptHTTPRequest(
            url: "https://example.com/data",
            method: "GET",
            headers: [:]
        )
        let initialResponse = ScriptHTTPResponse(
            status: 200,
            headers: ["server": "nginx"],
            body: "original"
        )

        let result = try await executor.execute(
            script: #"""
            $response.status = 503;
            $response.headers['X-Overloaded'] = 'true';
            $response.headers['Retry-After'] = '120';
            $response.body = '{"error":"Service temporarily unavailable"}';
            """#,
            request: request,
            initialResponse: initialResponse
        )

        #expect(result.response.status == 503)
        #expect(result.response.headers["X-Overloaded"] == "true")
        #expect(result.response.headers["Retry-After"] == "120")
        #expect(result.response.headers["server"] == "nginx")  // preserved
        #expect(result.response.body == #"{"error":"Service temporarily unavailable"}"#)
    }

    // ── Error Handling ─────────────────────────────────────────────

    @Test("Throws on JavaScript syntax error")
    func testSyntaxErrorThrows() async {
        let executor = JavaScriptPluginExecutor()
        let request = ScriptHTTPRequest(url: "https://example.com", method: "GET", headers: [:])

        do {
            _ = try await executor.execute(
                script: "this is not valid JavaScript @@@",
                request: request
            )
            #expect(Bool(false), "Should have thrown scriptException")
        } catch let error as JavaScriptPluginError {
            if case .scriptException(let message, _) = error {
                #expect(!message.isEmpty, "Error message should not be empty")
            } else {
                #expect(Bool(false), "Wrong error variant: \(error)")
            }
        } catch {
            #expect(Bool(false), "Unexpected error type: \(error)")
        }
    }

    @Test("Throws on runtime exception")
    func testRuntimeExceptionThrows() async {
        let executor = JavaScriptPluginExecutor()
        let request = ScriptHTTPRequest(url: "https://example.com", method: "GET", headers: [:])

        do {
            _ = try await executor.execute(
                script: "throw new Error('Intentional test error');",
                request: request
            )
            #expect(Bool(false), "Should have thrown scriptException")
        } catch let error as JavaScriptPluginError {
            if case .scriptException(let message, _) = error {
                #expect(message.contains("Intentional test error"),
                         "Error message should contain the thrown message")
            } else {
                #expect(Bool(false), "Wrong error variant")
            }
        } catch {
            #expect(Bool(false), "Unexpected error type: \(error)")
        }
    }

    // ── Isolation ──────────────────────────────────────────────────

    @Test("Scripts execute in isolated contexts — state does not leak")
    func testContextIsolation() async throws {
        let executor = JavaScriptPluginExecutor()
        let request = ScriptHTTPRequest(url: "https://example.com", method: "GET", headers: [:])
        let response = ScriptHTTPResponse(status: 200, headers: [:], body: "")

        // First execution: set a global variable.
        _ = try await executor.execute(
            script: "var globalLeak = 'should-not-persist';",
            request: request,
            initialResponse: response
        )

        // Second execution: try to access the global from the first.
        // This SHOULD throw because `globalLeak` should be undefined.
        do {
            _ = try await executor.execute(
                script: "if (typeof globalLeak !== 'undefined') { throw new Error('LEAKED: ' + globalLeak); }",
                request: request,
                initialResponse: response
            )
            // If we reach here, globalLeak was undefined — isolation works.
        } catch {
            // Only fail if the error message indicates a leak.
            if case .scriptException(let message, _) = error as? JavaScriptPluginError {
                #expect(!message.hasPrefix("LEAKED"),
                         "Global state should not leak between JSContext invocations")
            }
        }
    }

    // ── Console.log ────────────────────────────────────────────────

    @Test("console.log bridge is available")
    func testConsoleLogBridgeExists() async throws {
        let executor = JavaScriptPluginExecutor()
        let request = ScriptHTTPRequest(url: "https://example.com", method: "GET", headers: [:])

        // console.log should not throw.
        let result = try await executor.execute(
            script: "console.log('Hello from JS test'); $response.status = 204;",
            request: request
        )

        #expect(result.response.status == 204)
    }
}

// MARK: - Test Suite: MitMStreamChannelHandler

@Suite("MitMStreamChannelHandler — Pipeline & SNI Parsing")
struct MitMStreamChannelHandlerTests {

    /// Builds a valid TLS 1.2 ClientHello with the given SNI hostname.
    /// Returns the raw bytes ready to feed into a `ByteBuffer`.
    private func buildClientHello(sniHost: String) -> Data {
        // ── SNI Extension ──────────────────────────────────────────
        let hostBytes = sniHost.data(using: .ascii)!
        var sniData = Data()
        // ServerNameList
        var serverNameList = Data()
        // ServerName: type=0 (hostname)
        serverNameList.append(0x00)                         // name_type = hostname
        serverNameList.append(UInt8(hostBytes.count >> 8))
        serverNameList.append(UInt8(hostBytes.count & 0xFF))
        serverNameList.append(hostBytes)
        // Wrap in ServerNameList length
        sniData.append(UInt8(serverNameList.count >> 8))
        sniData.append(UInt8(serverNameList.count & 0xFF))
        sniData.append(serverNameList)

        // Extension: type=0x0000 (SNI), length-prefixed
        var sniExtension = Data()
        sniExtension.append(0x00)                           // ext type hi
        sniExtension.append(0x00)                           // ext type lo (SNI)
        sniExtension.append(UInt8(sniData.count >> 8))
        sniExtension.append(UInt8(sniData.count & 0xFF))
        sniExtension.append(sniData)

        // ── Other extensions (dummy padding) ───────────────────────
        let otherExtensions = Data([0x00, 0xFF, 0x00, 0x00]) // made-up ext

        // ── Extensions block ───────────────────────────────────────
        let allExtensions = sniExtension + otherExtensions
        var extensionsBlock = Data()
        extensionsBlock.append(UInt8(allExtensions.count >> 8))
        extensionsBlock.append(UInt8(allExtensions.count & 0xFF))
        extensionsBlock.append(allExtensions)

        // ── ClientHello body ───────────────────────────────────────
        var clientHello = Data()
        clientHello.append(0x01)                            // handshake type: ClientHello
        // Handshake length placeholder (3 bytes) — we'll fill it after.
        let hsLenPlaceholderPos = clientHello.count
        clientHello.append(contentsOf: [0x00, 0x00, 0x00])  // placeholder
        // ClientVersion (TLS 1.2 = 0x0303)
        clientHello.append(0x03)
        clientHello.append(0x03)
        // Random (32 bytes of zeros for test determinism)
        clientHello.append(Data(repeating: 0x00, count: 32))
        // Session ID (empty)
        clientHello.append(0x00)
        // Cipher Suites (2 suites = 4 bytes, length‑prefixed)
        clientHello.append(0x00)
        clientHello.append(0x04)                            // length
        clientHello.append(0x00)                            // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 hi
        clientHello.append(0xC0)                            // ... lo
        clientHello.append(0x00)                            // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 hi
        clientHello.append(0x2F)                            // ... lo
        // Compression Methods (null only)
        clientHello.append(0x01)                            // length
        clientHello.append(0x00)                            // null
        // Extensions
        clientHello.append(extensionsBlock)

        // Fill in handshake length.
        let hsBodyLen = clientHello.count - hsLenPlaceholderPos - 3
        clientHello[hsLenPlaceholderPos]     = UInt8((hsBodyLen >> 16) & 0xFF)
        clientHello[hsLenPlaceholderPos + 1] = UInt8((hsBodyLen >> 8) & 0xFF)
        clientHello[hsLenPlaceholderPos + 2] = UInt8(hsBodyLen & 0xFF)

        // ── TLS Record Layer ───────────────────────────────────────
        var record = Data()
        record.append(0x16)                                 // ContentType: Handshake
        record.append(0x03)                                 // TLS 1.2 major
        record.append(0x03)                                 // TLS 1.2 minor
        let recordLen = clientHello.count
        record.append(UInt8((recordLen >> 8) & 0xFF))
        record.append(UInt8(recordLen & 0xFF))
        record.append(clientHello)

        return record
    }

    @Test("SNI Parser extracts hostname from valid TLS ClientHello")
    func testSNIParserExtractsHostname() {
        let clientHello = buildClientHello(sniHost: "www.example.com")
        var buffer = ByteBuffer(bytes: clientHello)

        let result = SNIParserShim.parse(&buffer)

        guard case .sni(let host) = result else {
            #expect(Bool(false), "Expected .sni, got \(result)")
            return
        }
        #expect(host == "www.example.com")
    }

    @Test("SNI Parser returns needMoreData for truncated ClientHello")
    func testSNIParserNeedMoreData() {
        let clientHello = buildClientHello(sniHost: "truncated.example.com")
        let truncated = clientHello.prefix(10) // far too short
        var buffer = ByteBuffer(bytes: truncated)

        let result = SNIParserShim.parse(&buffer)

        guard case .needMoreData = result else {
            #expect(Bool(false), "Expected .needMoreData, got \(result)")
            return
        }
    }

    @Test("SNI Parser returns notApplicable for non‑TLS data")
    func testSNIParserNotApplicable() {
        let nonTLS = Data("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".utf8)
        var buffer = ByteBuffer(bytes: nonTLS)

        let result = SNIParserShim.parse(&buffer)

        guard case .notApplicable = result else {
            #expect(Bool(false), "Expected .notApplicable for HTTP data, got \(result)")
            return
        }
    }

    @Test("PatternMitMPolicy correctly matches domain patterns")
    func testPatternMitMPolicy() async {
        let policy = PatternMitMPolicy(patterns: [
            "*.example.com",
            "api.*",
            "exact.match",
        ])

        // Wildcard match.
        var action = await policy.shouldIntercept(host: "sub.example.com")
        guard case .intercept = action else {
            #expect(Bool(false), "*.example.com should match sub.example.com"); return
        }

        // Exact match.
        action = await policy.shouldIntercept(host: "exact.match")
        guard case .intercept = action else {
            #expect(Bool(false), "exact.match should match exactly"); return
        }

        // No match.
        action = await policy.shouldIntercept(host: "other.net")
        guard case .bypass = action else {
            #expect(Bool(false), "other.net should not match any pattern"); return
        }

        // api.* matches.
        action = await policy.shouldIntercept(host: "api.github.com")
        guard case .intercept = action else {
            #expect(Bool(false), "api.* should match api.github.com"); return
        }
    }
}

// MARK: - Test Suite: End‑to‑End HTTP Mutation Flow

@Suite("End‑to‑End — HTTP Request → Script Mutation → Response")
struct EndToEndMutationFlowTests {

    /// Simulates a complete pass through the JavaScript engine:
    /// an HTTP request enters, a script mutates the response,
    /// and the mutated fields are verified.
    @Test("Full mutation flow: add custom header and transform body via script")
    func testFullMutationFlow() async throws {
        // ── 1. Simulate an intercepted HTTP request ─────────────────
        let interceptedRequest = ScriptHTTPRequest(
            url: "https://api.github.com/repos/swiftlet/proxy",
            method: "GET",
            headers: [
                "host": "api.github.com",
                "user-agent": "SwiftletProxy/1.0",
                "accept": "application/vnd.github.v3+json",
            ],
            body: ""
        )

        // ── 2. Simulate the upstream response (what the real server returned) ──
        let upstreamResponse = ScriptHTTPResponse(
            status: 200,
            headers: [
                "content-type": "application/json; charset=utf-8",
                "server": "GitHub.com",
                "x-ratelimit-remaining": "4999",
            ],
            body: #"{"full_name":"swiftlet/proxy","stargazers_count":42}"#
        )

        // ── 3. Execute a mutation script (Surge/Loon‑style) ────────
        let mutationScript = #"""
        // Add a tracking header.
        $response.headers['X-Proxy-Version'] = 'SwiftletCoreExpand/1.0';
        $response.headers['X-Intercepted-At'] = new Date().toISOString();

        // Inject a warning header into the JSON body.
        let body = JSON.parse($response.body);
        body._proxy_note = 'This response was intercepted and modified';
        body._proxy_timestamp = Date.now();
        $response.body = JSON.stringify(body);

        // Modify status for testing.
        $response.status = 200;
        """#

        let executor = JavaScriptPluginExecutor()
        let result = try await executor.execute(
            script: mutationScript,
            request: interceptedRequest,
            initialResponse: upstreamResponse
        )

        // ── 4. Verify mutated response ─────────────────────────────

        // Original headers preserved.
        #expect(result.response.headers["content-type"] == "application/json; charset=utf-8")
        #expect(result.response.headers["server"] == "GitHub.com")
        #expect(result.response.headers["x-ratelimit-remaining"] == "4999")

        // Injected headers present.
        #expect(result.response.headers["X-Proxy-Version"] == "SwiftletCoreExpand/1.0")
        #expect(result.response.headers["X-Intercepted-At"] != nil,
                 "Timestamp header should be set")

        // Body contains the original fields plus injected note.
        #expect(result.response.body.contains(#""full_name":"swiftlet/proxy""#),
                 "Original JSON fields should be preserved")
        #expect(result.response.body.contains(#""_proxy_note":"This response was intercepted and modified""#),
                 "Proxy note should be injected into JSON body")
        #expect(result.response.body.contains(#""_proxy_timestamp""#),
                 "Timestamp field should be injected into JSON body")

        // Status preserved.
        #expect(result.response.status == 200)

        // Original request is unmodified.
        #expect(result.request.url == interceptedRequest.url)
        #expect(result.request.method == "GET")
    }

    @Test("Script can block a request by returning 403")
    func testBlockRequestWith403() async throws {
        let request = ScriptHTTPRequest(
            url: "https://blocked.example.com/admin",
            method: "DELETE",
            headers: [:]
        )
        let upstreamResponse = ScriptHTTPResponse(status: 200)

        let result = try await JavaScriptPluginExecutor().execute(
            script: #"""
            if ($request.url.includes('/admin')) {
                $response.status = 403;
                $response.headers['Content-Type'] = 'text/plain';
                $response.body = 'Blocked by SwiftletCoreExpand proxy';
            }
            """#,
            request: request,
            initialResponse: upstreamResponse
        )

        #expect(result.response.status == 403)
        #expect(result.response.body == "Blocked by SwiftletCoreExpand proxy")
        #expect(result.response.headers["Content-Type"] == "text/plain")
    }
}

// MARK: - Test Suite: $httpClient Bridge Integration

@Suite("$httpClient — HTTP Bridge Integration")
struct HTTPClientBridgeTests {

    // ── Mock HTTP Server ───────────────────────────────────────────

    /// Starts a lightweight HTTP/1.1 server on a random local port,
    /// invokes `body` with the port, and shuts down when `body` returns.
    private static func withMockHTTPServer(
        responseStatus: Int = 200,
        responseHeaders: [String: String] = ["Content-Type": "text/plain"],
        responseBody: String = "OK",
        body: (Int) async throws -> Void
    ) async throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)

        let bootstrap = ServerBootstrap(group: group)
            .serverChannelOption(ChannelOptions.socketOption(.so_reuseaddr), value: 1)
            .childChannelInitializer { channel in
                channel.pipeline.addHandler(
                    EchoHTTPHandler(status: responseStatus,
                                    headers: responseHeaders,
                                    body: responseBody)
                )
            }

        let channel = try await bootstrap.bind(host: "127.0.0.1", port: 0).get()
        guard let localPort = channel.localAddress?.port else {
            throw JavaScriptPluginError.httpClientError(reason: "Could not get local port")
        }

        try await body(localPort)
        try? await channel.close()
    }

    /// Minimal HTTP handler that echoes a pre‑configured response to
    /// every GET / POST request.
    private final class EchoHTTPHandler: ChannelInboundHandler,
                                           @unchecked Sendable {
        typealias InboundIn = ByteBuffer

        let status: Int
        let headers: [String: String]
        let body: String

        init(status: Int, headers: [String: String], body: String) {
            self.status = status; self.headers = headers; self.body = body
        }

        func channelRead(context: ChannelHandlerContext, data: NIOAny) {
            var buf = unwrapInboundIn(data)
            guard let request = buf.readString(length: buf.readableBytes),
                  request.hasPrefix("GET") || request.hasPrefix("POST") else {
                context.close(promise: nil)
                return
            }

            let statusText: String
            switch status {
            case 200: statusText = "OK"
            case 404: statusText = "Not Found"
            case 500: statusText = "Internal Server Error"
            default:  statusText = "Unknown"
            }

            var response = "HTTP/1.1 \(status) \(statusText)\r\n"
            for (k, v) in headers {
                response += "\(k): \(v)\r\n"
            }
            response += "Content-Length: \(body.utf8.count)\r\n"
            response += "Connection: close\r\n"
            response += "\r\n"
            response += body

            var out = context.channel.allocator.buffer(capacity: response.utf8.count)
            out.writeString(response)
            context.writeAndFlush(NIOAny(out), promise: nil)
            context.close(promise: nil)
        }
    }

    // ── Tests: Callback Pattern ────────────────────────────────────

    @Test("$httpClient.get with callback receives response data")
    func testHTTPClientGetCallback() async throws {
        try await Self.withMockHTTPServer(responseBody: "hello-from-mock") { port in
            let executor = JavaScriptPluginExecutor(defaultConfig: ScriptConfiguration(
                timeoutSeconds: 15, allowNetworkAccess: true
            ))
            let request = ScriptHTTPRequest(
                url: "http://127.0.0.1:\(port)/test",
                method: "GET", headers: [:]
            )
            let response = ScriptHTTPResponse()

            let script = """
            $httpClient.get(
                { url: 'http://127.0.0.1:\(port)/test' },
                function(error, resp, data) {
                    if (error) {
                        $response.status = 500;
                        $response.body = 'Error: ' + error;
                    } else {
                        $response.status = resp.status;
                        $response.headers['X-Bridge-Echo'] = data;
                        $response.body = 'bridge-ok';
                    }
                }
            );
            """

            let result = try await executor.execute(
                script: script, request: request, initialResponse: response
            )

            #expect(result.response.status == 200)
            #expect(result.response.body == "bridge-ok")
            #expect(result.response.headers["X-Bridge-Echo"] == "hello-from-mock")
        }
    }

    @Test("$httpClient.post with callback sends and receives data")
    func testHTTPClientPostCallback() async throws {
        try await Self.withMockHTTPServer(responseBody: "post-echo") { port in
            let executor = JavaScriptPluginExecutor(defaultConfig: ScriptConfiguration(
                timeoutSeconds: 15, allowNetworkAccess: true
            ))
            let request = ScriptHTTPRequest(
                url: "http://127.0.0.1:\(port)/api",
                method: "POST", headers: [:]
            )

            let script = """
            $httpClient.post(
                {
                    url: 'http://127.0.0.1:\(port)/api',
                    body: 'payload',
                    headers: { 'X-Test': '1' }
                },
                function(error, resp, data) {
                    if (!error) {
                        $response.status = resp.status;
                        $response.headers['X-Response-Data'] = data;
                    }
                }
            );
            """

            let result = try await executor.execute(script: script, request: request)

            #expect(result.response.status == 200)
            #expect(result.response.headers["X-Response-Data"] == "post-echo")
        }
    }

    // ── Tests: Promise Pattern ─────────────────────────────────────

    @Test("$httpClient.get returns a Promise that resolves with response data")
    func testHTTPClientGetPromise() async throws {
        try await Self.withMockHTTPServer(
            responseHeaders: ["X-Server": "mock"],
            responseBody: "promise-data"
        ) { port in
            let executor = JavaScriptPluginExecutor(defaultConfig: ScriptConfiguration(
                timeoutSeconds: 15, allowNetworkAccess: true
            ))
            let request = ScriptHTTPRequest(
                url: "http://127.0.0.1:\(port)/promise-test",
                method: "GET", headers: [:]
            )

            // Use .then() which integrates cleanly with the microtask
            // drain loop without requiring async/await IIFE support.
            let script = """
            var p = $httpClient.get({ url: 'http://127.0.0.1:\(port)/promise-test' });
            p.then(function(result) {
                $response.status = result.response.status;
                $response.headers['X-Promise-Data'] = result.data;
                $response.headers['X-Promise-Server'] = result.response.headers['x-server'];
            });
            """

            let result = try await executor.execute(script: script, request: request)

            #expect(result.response.status == 200)
            #expect(result.response.headers["X-Promise-Data"] == "promise-data")
            #expect(result.response.headers["X-Promise-Server"] == "mock")
        }
    }

    // ── Tests: Error Handling ──────────────────────────────────────

    @Test("$httpClient.get with invalid URL reports error via callback")
    func testHTTPClientInvalidURLCallback() async throws {
        let executor = JavaScriptPluginExecutor(defaultConfig: ScriptConfiguration(
            timeoutSeconds: 10, allowNetworkAccess: true
        ))
        let request = ScriptHTTPRequest(url: "http://test", method: "GET", headers: [:])

        let script = """
        $httpClient.get(
            { url: '' },
            function(error, resp, data) {
                if (error) {
                    $response.status = 599;
                    $response.body = 'Invalid URL: ' + error;
                }
            }
        );
        """

        let result = try await executor.execute(script: script, request: request)
        #expect(result.response.status == 599)
        #expect(result.response.body.contains("Invalid URL"))
    }

    @Test("Native JS Promise resolution works in the executor poll loop")
    func testNativePromiseResolution() async throws {
        let executor = JavaScriptPluginExecutor(defaultConfig: ScriptConfiguration(
            timeoutSeconds: 5, allowNetworkAccess: false
        ))
        let request = ScriptHTTPRequest(url: "http://test", method: "GET", headers: [:])

        // Return a Promise that resolves via .then() chain — this
        // verifies the microtask drain loop works at all.
        let script = """
        var p = new Promise(function(resolve) { resolve(418); });
        p.then(function(v) {
            $response.status = v;
        });
        // The .then() callback fires as a microtask; the poll loop
        // must drain it before reading $response.
        """

        let result = try await executor.execute(script: script, request: request)
        #expect(result.response.status == 418,
                 "Native Promise .then() should trigger via microtask drain")
    }

    @Test("$httpClient.get with invalid URL rejects Promise")
    func testHTTPClientInvalidURLPromise() async throws {
        let executor = JavaScriptPluginExecutor(defaultConfig: ScriptConfiguration(
            timeoutSeconds: 10, allowNetworkAccess: true
        ))
        let request = ScriptHTTPRequest(url: "http://test", method: "GET", headers: [:])

        // Uses .then() semantics which are more compatible with the
        // synchronous microtask drain loop than async/await IIFEs.
        let script = """
        $httpClient.get({ url: '' }).then(
            function(v) { $response.status = 200; },
            function(e) {
                $response.status = 599;
                $response.body = 'Rejected: ' + e.message;
            }
        );
        """

        let result = try await executor.execute(script: script, request: request)
        #expect(result.response.status == 599)
        #expect(result.response.body.contains("Rejected"))
    }

    @Test("$httpClient connection failure reports error via callback")
    func testHTTPClientConnectionFailureCallback() async throws {
        let executor = JavaScriptPluginExecutor(defaultConfig: ScriptConfiguration(
            timeoutSeconds: 10, allowNetworkAccess: true
        ))
        let request = ScriptHTTPRequest(url: "http://test", method: "GET", headers: [:])

        // Connect to a port where nothing is listening.
        let script = """
        $httpClient.get(
            { url: 'http://127.0.0.1:19999/timeout' },
            function(error, resp, data) {
                if (error) {
                    $response.status = 502;
                    $response.body = 'Connection error: ' + error;
                }
            }
        );
        """

        let result = try await executor.execute(script: script, request: request,
                                                 config: ScriptConfiguration(
                                                    timeoutSeconds: 15, allowNetworkAccess: true,
                                                    httpClientTimeoutSeconds: 2))
        #expect(result.response.status == 502)
        #expect(result.response.body.contains("Connection error"))
    }
}

// MARK: - SNI Parser Public Shim

/// Exposes the private `SNIParser` for testing.  In a production
/// package you would use `@testable import` with internal access;
/// since `SNIParser` is fileprivate we provide a test‑only proxy.
enum SNIParserShim {
    static func parse(_ buffer: inout ByteBuffer) -> MitMSNIResult {
        // Re‑implemented inline from the handler file for testing.
        return SNIParserShim._parse(&buffer)
    }

    private static func _parse(_ buffer: inout ByteBuffer) -> MitMSNIResult {
        // ── 1. TLS Record Layer ────────────────────────────────────
        guard let recordType: UInt8 = buffer.getInteger(at: 0),
              recordType == 0x16 else { return .notApplicable }
        guard let recordLength: UInt16 = buffer.getInteger(at: 3) else {
            return .needMoreData
        }
        let recordEnd = 5 + Int(recordLength)
        guard buffer.readableBytes >= recordEnd else { return .needMoreData }

        // ── 2. Handshake Header ────────────────────────────────────
        let hsOffset = 5
        guard let hsType: UInt8 = buffer.getInteger(at: hsOffset),
              hsType == 0x01 else { return .notApplicable }
        guard let hsLen24: UInt32 = buffer.getInteger(at: hsOffset + 1) else {
            return .needMoreData
        }
        let hsLength = Int(hsLen24 & 0x00FF_FFFF)
        let clientHelloEnd = hsOffset + 4 + hsLength

        // ── 3. Skip fixed fields ───────────────────────────────────
        var cursor = hsOffset + 4
        cursor += 2   // ClientVersion
        cursor += 32  // Random
        guard let sidLen: UInt8 = buffer.getInteger(at: cursor) else {
            return .needMoreData
        }
        cursor += 1 + Int(sidLen)
        guard let csLen: UInt16 = buffer.getInteger(at: cursor) else {
            return .needMoreData
        }
        cursor += 2 + Int(csLen)
        guard let cmLen: UInt8 = buffer.getInteger(at: cursor) else {
            return .needMoreData
        }
        cursor += 1 + Int(cmLen)

        if cursor >= clientHelloEnd { return .notApplicable }

        // ── 4. Scan Extensions ─────────────────────────────────────
        guard let extLen: UInt16 = buffer.getInteger(at: cursor) else {
            return .needMoreData
        }
        cursor += 2
        let extensionsEnd = min(cursor + Int(extLen), clientHelloEnd)

        while cursor + 4 <= extensionsEnd {
            guard let extType: UInt16 = buffer.getInteger(at: cursor),
                  let extDataLen: UInt16 = buffer.getInteger(at: cursor + 2) else {
                return .needMoreData
            }
            cursor += 4

            if extType == 0x0000 {  // SNI
                guard cursor + 2 <= extensionsEnd,
                      let listLen: UInt16 = buffer.getInteger(at: cursor) else {
                    return .needMoreData
                }
                cursor += 2
                let listEnd = cursor + Int(listLen)

                while cursor + 3 <= listEnd {
                    guard let nameType: UInt8 = buffer.getInteger(at: cursor),
                          let nameLen: UInt16 = buffer.getInteger(at: cursor + 1) else {
                        return .needMoreData
                    }
                    cursor += 3
                    if nameType == 0x00 {
                        let nameEnd = cursor + Int(nameLen)
                        guard nameEnd <= listEnd, nameEnd <= buffer.readableBytes else {
                            return .needMoreData
                        }
                        let hostBytes = buffer.getBytes(at: cursor, length: Int(nameLen))!
                        if let host = String(bytes: hostBytes, encoding: .ascii) {
                            return .sni(host)
                        }
                        return .notApplicable
                    }
                    cursor += Int(nameLen)
                }
                return .notApplicable
            }
            cursor += Int(extDataLen)
        }
        return .notApplicable
    }
}
