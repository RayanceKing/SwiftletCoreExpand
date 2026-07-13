# SwiftletCoreExpand

**Layer‑7 Application Proxy Extension** for [SwiftletCore](https://github.com/RayanceKing/SwiftletCore)

A high‑fidelity, production‑grade Swift package that extends the L3/L4 proxy kernel with advanced Layer‑7 features: TLS Man‑in‑the‑Middle interception, dynamic certificate minting, HTTP codec streaming, and a Surge/Loon‑compatible JavaScript plugin execution engine — all under strict Swift 6 Sendable isolation with zero‑leak memory guarantees.

---

## Architecture

```
┌──────────────────────────────────────────────────────────────────┐
│                  SwiftletCoreExpandEngine                        │
│                                                                   │
│  ┌───────────────────────┐  ┌──────────────────────────────────┐ │
│  │  SwiftletEngine (L3)  │  │  MitMCertificateManager (CA)     │ │
│  │  · SOCKS5 / HTTP      │  │  · Root CA gen & PEM export      │ │
│  │  · Routing / Pool     │  │  · Dynamic host cert minting     │ │
│  │  · DNS Racing         │  │  · In‑memory cert cache          │ │
│  └───────┬───────────────┘  └────────────────┬─────────────────┘ │
│          │                                    │                   │
│          │    ┌───────────────────────────────┴─────────────────┐ │
│          ├────►  JavaScriptPluginExecutor (L7 Script Engine)    │ │
│          │    │  · $request / $response bridge                  │ │
│          │    │  · $httpClient.get / .post (async NIO I/O)      │ │
│          │    │  · Surge / Loon API compatibility               │ │
│          │    └─────────────────────────────────────────────────┘ │
│          │                                    │                   │
│          │    ┌────────────────────────────────┴────────────────┐ │
│          └────►  MitMStreamChannelHandler (TLS Interception)    │ │
│               │  · SNI extraction from ClientHello              │ │
│               │  · Dynamic pipeline reconfiguration            │ │
│               │  · HTTP request / response decoding            │ │
│               └────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────────┘
```

---

## Four Core Pillars

### 1. Root CA & Dynamic Certificate Minting
`Sources/SwiftletCoreExpand/Crypto/MitMCertificateManager.swift`

- Actor‑isolated Root CA lifecycle (ECDSA P‑256 or RSA‑2048)
- ASN.1 DER X.509 v3 certificate builder (zero external dependencies)
- Dynamic host certificate forging with Subject Alternative Name (SAN)
- In‑memory cache with lazy eviction (≤512 entries, sub‑millisecond hits)
- PEM export for system trust‑store installation

### 2. TLS MitM Stream Handler
`Sources/SwiftletCoreExpand/Pipeline/MitMStreamChannelHandler.swift`

- `ChannelInboundHandler` for TLS ClientHello SNI extraction
- Dynamic pipeline reconfiguration: injects `NIOSSLServerHandler` + HTTP codecs
- PKCS#8 private‑key export for NIOSSL integration
- Pattern‑based domain interception policy with wildcard matching

### 3. JavaScript Plugin Execution Engine
`Sources/SwiftletCoreExpand/Scripting/JavaScriptPluginExecutor.swift`

- Isolated `JSContext` per invocation via `JSVirtualMachine`
- Surge/Loon‑compatible bridge API:
  - `$request` — `{ url, method, headers, body }` (read‑only, frozen)
  - `$response` — `{ status, headers, body }` (read‑write)
  - `$httpClient.get(options, callback?)` / `$httpClient.post(options, callback?)`
- Dual callback/Promise architecture
- Async HTTP I/O via native SwiftNIO `ClientBootstrap`
- Cross‑thread callback resolution via `JSVirtualMachine` lock serialization
- `NSLock`‑protected pending‑request registry
- Configurable request timeout, max response body size

### 4. Monolithic Cross‑Package Orchestrator
`Sources/SwiftletCoreExpand/Engine/SwiftletCoreExpandEngine.swift`

- Single‑entry facade coordinating L3 core + L7 expansion features
- One‑line boot: `engine.start(configuration:)`
- Graceful zero‑leak shutdown: purge certs → drain promises → core teardown
- Script pre‑loading with syntax validation and SHA‑256 checksums
- MitM policy activation from domain patterns
- Comprehensive `ExpandEngineDiagnostics` snapshot

---

## Quick Start

### Package Dependency

```swift
// Package.swift
.package(path: "../SwiftletCoreExpand"),
```

```swift
.target(
    name: "YourTarget",
    dependencies: [
        "SwiftletCoreExpand",
    ]
)
```

### Basic Usage

```swift
import SwiftletCoreExpand

// 1. Create configuration
let config = ExpandEngineConfiguration(
    nodes: [
        .shadowsocks(
            host: "proxy.example.com", port: 443,
            cipher: "chacha20-ietf-poly1305",
            password: "your-password",
            obfsMode: nil, obfsHost: nil
        )
    ],
    rules: [
        .domainSuffix("google.com", decision: .proxy),
        .domainKeyword("ads", decision: .block),
    ],
    mitmDomains: ["*.example.com", "api.test.local"],
    scriptURLs: [
        Bundle.main.url(forResource: "my-plugin", withExtension: "js")!
    ],
    localSocksPort: 1080,
    localHttpPort: 8080,
    rootCAAlgorithm: .ecdsaP256
)

// 2. Create engine and boot
let engine = SwiftletCoreExpandEngine()
try await engine.start(configuration: config)

// 3. Export Root CA for device trust installation
if let pem = await engine.rootCAPEMString() {
    print(pem)  // Install this certificate on the device
}

// 4. Execute scripts at runtime
let result = try await engine.executeScript(
    """
    $response.status = 302;
    $response.headers['Location'] = 'https://redirect.example.com';
    """,
    request: ScriptHTTPRequest(
        url: "https://example.com/api",
        method: "GET",
        headers: ["accept": "application/json"]
    )
)
print(result.response.status)  // 302

// 5. Graceful shutdown
try await engine.shutdown()
```

### JavaScript Plugin Example

```javascript
// Surge/Loon-compatible script
$httpClient.get(
    { url: 'https://api.ipify.org?format=json' },
    function(error, resp, data) {
        if (!error) {
            var ip = JSON.parse(data).ip;
            $response.headers['X-Client-IP'] = ip;
        }
        $done();
    }
);
```

Promise mode:
```javascript
var result = await $httpClient.get({ url: 'https://httpbin.org/json' });
$response.body = result.data;
$response.status = result.response.status;
```

### Diagnostics

```swift
let diag = await engine.diagnostics()
print("State: \(diag.state)")
print("Core state: \(diag.coreState)")
print("Cached host certs: \(diag.cachedHostCerts)")
print("Scripts: \(diag.validScriptCount)/\(diag.scriptCount) valid")
print("Pool idle channels: \(diag.poolIdleChannels)")
print("MitM domains: \(diag.mitmDomainCount)")
```

---

## Package Structure

```
SwiftletCoreExpand/
├── Package.swift
├── README.md
├── Sources/SwiftletCoreExpand/
│   ├── SwiftletCoreExpand.swift              # Module entry point
│   ├── Crypto/
│   │   └── MitMCertificateManager.swift       # Root CA + host cert minting
│   ├── Pipeline/
│   │   └── MitMStreamChannelHandler.swift     # TLS interception handler
│   ├── Scripting/
│   │   └── JavaScriptPluginExecutor.swift     # JS sandbox engine
│   └── Engine/
│       └── SwiftletCoreExpandEngine.swift     # Monolithic orchestrator
└── Tests/SwiftletCoreExpandTests/
    ├── SwiftletCoreExpandTests.swift           # Core unit tests (31 tests)
    └── SwiftletCoreExpandEngineTests.swift     # Engine integration tests (20 tests)
```

---

## Dependencies

| Package | Version | Purpose |
|---|---|---|
| `SwiftletCore` | local path | L3/L4 proxy kernel |
| `swift-nio` | ≥2.0.0 | Asynchronous I/O |
| `swift-nio-ssl` | ≥2.0.0 | TLS via BoringSSL |
| `CryptoKit` | (system) | SHA‑256 hashing |
| `Security` | (system) | Key generation, X.509 |
| `JavaScriptCore` | (system) | JS sandbox execution |

---

## Platform Requirements

| Platform | Minimum Version |
|---|---|
| iOS | 15.0 |
| macOS | 12.0 |
| tvOS | 15.0 |
| visionOS | 1.0 |

---

## License

See [LICENSE](LICENSE)
