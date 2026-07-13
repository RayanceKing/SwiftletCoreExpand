//===----------------------------------------------------------------------===//
//
//  JavaScriptPluginExecutor.swift
//  SwiftletCoreExpand
//
//  Sandboxed JavaScript execution engine built on Apple's JavaScriptCore.
//  Exposes a Surge / Loon‑compatible bridge API:
//
//    • `$request`   — { url, method, headers, body }           (read‑only)
//    • `$response`  — { status, headers, body }                (read‑write)
//    • `$httpClient` — { get(options, cb?), post(options, cb?) } (async I/O)
//
//  `$httpClient` supports dual callback / Promise invocation and
//  routes HTTP requests through native SwiftNIO `ClientBootstrap`
//  connections, satisfying strict Swift 6 Sendable isolation.
//
//===----------------------------------------------------------------------===//

import Foundation
@preconcurrency import JavaScriptCore
@preconcurrency import NIOCore
@preconcurrency import NIOPosix
@preconcurrency import NIOSSL
import SwiftletCore

// MARK: - HTTP Data Model

public struct ScriptHTTPRequest: Sendable {
    public let url: String
    public let method: String
    public let headers: [String: String]
    public let body: String

    public init(url: String, method: String, headers: [String: String], body: String = "") {
        self.url = url; self.method = method; self.headers = headers; self.body = body
    }
}

public struct ScriptHTTPResponse: Sendable {
    public var status: Int
    public var headers: [String: String]
    public var body: String

    public init(status: Int = 200, headers: [String: String] = [:], body: String = "") {
        self.status = status; self.headers = headers; self.body = body
    }
}

public struct ScriptExecutionResult: Sendable {
    public let request: ScriptHTTPRequest
    public let response: ScriptHTTPResponse
}

// MARK: - Errors

public enum JavaScriptPluginError: Error, Sendable {
    case scriptException(message: String, line: Int)
    case timeout
    case invalidReturnValue
    case httpClientError(reason: String)
}

// MARK: - Configuration

public struct ScriptConfiguration: Sendable {
    public var timeoutSeconds: Double
    public var allowNetworkAccess: Bool
    /// Enable the `$httpClient` bridge (default `true` when
    /// `allowNetworkAccess` is `true`).
    public var httpClientEnabled: Bool
    /// Maximum response body bytes before truncation (default 5 MB).
    public var httpClientMaxResponseBytes: Int
    /// Per‑request timeout in seconds (default 10.0).
    public var httpClientTimeoutSeconds: Double

    public init(
        timeoutSeconds: Double = 3.0,
        allowNetworkAccess: Bool = false,
        httpClientEnabled: Bool = true,
        httpClientMaxResponseBytes: Int = 5_000_000,
        httpClientTimeoutSeconds: Double = 10.0
    ) {
        self.timeoutSeconds = timeoutSeconds
        self.allowNetworkAccess = allowNetworkAccess
        self.httpClientEnabled = httpClientEnabled
        self.httpClientMaxResponseBytes = httpClientMaxResponseBytes
        self.httpClientTimeoutSeconds = httpClientTimeoutSeconds
    }

    public static let `default` = ScriptConfiguration()
}

// MARK: - HTTP Client Result (Sendable)

/// Captures the outcome of an `$httpClient` request for dispatch back
/// to the JavaScript queue.
private struct HTTPClientResult: Sendable {
    let requestID: String
    let generation: UInt64
    let error: String?
    let status: Int
    let headers: [String: String]
    let body: String
}

// MARK: - Pending HTTP Request Entry

/// Holds JS‑side callback / Promise references.  Only ever accessed
/// from the serial JavaScript queue.
private final class PendingHTTPRequest {
    let generation: UInt64
    let context: JSContext
    let callback: JSValue?          // function(error, response, data)
    let resolve: JSValue?           // Promise resolve(value)
    let reject: JSValue?            // Promise reject(error)

    init(generation: UInt64, context: JSContext,
         callback: JSValue?, resolve: JSValue?, reject: JSValue?) {
        self.generation = generation
        self.context = context
        self.callback = callback
        self.resolve = resolve
        self.reject = reject
    }
}

// MARK: - JavaScript Plugin Executor

public final class JavaScriptPluginExecutor: @unchecked Sendable {

    // ── Shared HTTP Event Loop ─────────────────────────────────────
    /// A shared, low‑thread‑count event‑loop group dedicated to
    /// `$httpClient` requests.
    fileprivate static let httpClientELG: EventLoopGroup =
        MultiThreadedEventLoopGroup(numberOfThreads: 2)

    // ── Isolation ──────────────────────────────────────────────────
    private let virtualMachine: JSVirtualMachine = JSVirtualMachine()!
    private let queue = DispatchQueue(
        label: "com.swiftlet.javascript-plugin-executor",
        qos: .userInitiated
    )
    private let defaultConfig: ScriptConfiguration

    /// An optional reference to the central routing engine, used to
    /// power the `$proxy` global bridge.  When set, every JS execution
    /// context receives a `$proxy` object whose `.select()` method
    /// dispatches to `RoutingEngine.selectOption(inGroup:optionName:)`.
    public let routingEngine: RoutingEngine?

    /// Monotonically‑increasing generation counter.  Incremented at
    /// the start of each `_execute` call so that stale HTTP callbacks
    /// from a previous execution are silently dropped.
    private var executionGeneration: UInt64 = 0

    /// Pending `$httpClient` requests keyed by random request ID.
    /// Protected by `pendingLock`; may be accessed from any thread.
    private var pendingHTTPRequests: [String: PendingHTTPRequest] = [:]
    private let pendingLock = NSLock()

    /// Number of pending HTTP callbacks not yet fired.  Protected by
    /// `pendingLock`; the poll loop in `_execute` reads it to know
    /// when all callbacks have been delivered.
    private var pendingHTTPCallbackCount: Int = 0

    // MARK: - Initialisation

    /// - Parameters:
    ///   - defaultConfig: Default execution configuration.
    ///   - routingEngine: Optional central routing engine for `$proxy` bridge.
    public init(defaultConfig: ScriptConfiguration = .default,
                routingEngine: RoutingEngine? = nil) {
        self.defaultConfig = defaultConfig
        self.routingEngine = routingEngine
    }

    // MARK: - Public API

    public func execute(
        script: String,
        request: ScriptHTTPRequest,
        initialResponse: ScriptHTTPResponse = ScriptHTTPResponse(),
        config: ScriptConfiguration? = nil
    ) async throws -> ScriptExecutionResult {

        let cfg = config ?? defaultConfig

        return try await withCheckedThrowingContinuation { continuation in
            queue.async { [virtualMachine] in
                do {
                    let result = try self._execute(
                        script: script,
                        request: request,
                        initialResponse: initialResponse,
                        config: cfg,
                        vm: virtualMachine
                    )
                    continuation.resume(returning: result)
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    // MARK: - Internal Execution

    private func _execute(
        script: String,
        request: ScriptHTTPRequest,
        initialResponse: ScriptHTTPResponse,
        config: ScriptConfiguration,
        vm: JSVirtualMachine
    ) throws -> ScriptExecutionResult {

        // ── Bump generation & clear stale state ────────────────────
        executionGeneration &+= 1
        let gen = executionGeneration
        pendingLock.withLock {
            pendingHTTPRequests.removeAll()
            pendingHTTPCallbackCount = 0
        }

        // ── 1. Create isolated JSContext ───────────────────────────
        guard let context = JSContext(virtualMachine: vm) else {
            throw JavaScriptPluginError.scriptException(
                message: "Failed to create JSContext", line: 0)
        }

        // ── 2. Inject bridge globals ───────────────────────────────
        injectBridgeObjects(into: context, request: request,
                            response: initialResponse, config: config,
                            generation: gen)

        // ── 3. Evaluate user script ────────────────────────────────
        _ = context.evaluateScript(script,
                                   withSourceURL: URL(string: "plugin://script.js"))
        if let exc = context.exception, !exc.isUndefined {
            let msg = exc.toString() ?? "Unknown error"
            let line = Int(exc.objectForKeyedSubscript("line")?.toInt32() ?? 0)
            throw JavaScriptPluginError.scriptException(message: msg, line: line)
        }

        // ── 4. Drain microtasks and await HTTP callbacks ────────────
        //     The combined poll loop drains both JS microtasks
        //     (Promise reactions) and native HTTP callbacks.
        try awaitCompletion(context: context, timeout: config.timeoutSeconds)

        // ── 5. Read back $response ─────────────────────────────────
        let finalResponse = extractResponse(from: context)

        // ── 6. Cleanup ─────────────────────────────────────────────
        pendingLock.withLock {
            pendingHTTPRequests.removeAll()
            pendingHTTPCallbackCount = 0
        }

        return ScriptExecutionResult(request: request, response: finalResponse)
    }

    // MARK: - Bridge Injection

    private func injectBridgeObjects(
        into context: JSContext,
        request: ScriptHTTPRequest,
        response: ScriptHTTPResponse,
        config: ScriptConfiguration,
        generation: UInt64
    ) {
        let global = context.globalObject

        // ── $request ───────────────────────────────────────────────
        let jsReq = buildRequestObject(in: context, request: request)
        global?.setValue(jsReq, forProperty: "$request")
        context.evaluateScript("Object.freeze($request); Object.freeze($request.headers);")

        // ── $response ──────────────────────────────────────────────
        let jsResp = buildResponseObject(in: context, response: response)
        global?.setValue(jsResp, forProperty: "$response")

        // ── console ────────────────────────────────────────────────
        let consoleLog: @convention(block) (String) -> Void = { print("[JS] \($0)") }
        let consoleObj = JSValue(newObjectIn: context)
        consoleObj?.setValue(unsafeBitCast(consoleLog, to: AnyObject.self), forProperty: "log")
        global?.setValue(consoleObj, forProperty: "console")

        // ── $httpClient ────────────────────────────────────────────
        if config.allowNetworkAccess && config.httpClientEnabled {
            let httpClientObj = buildHTTPClientObject(in: context,
                                                       config: config,
                                                       generation: generation)
            global?.setValue(httpClientObj, forProperty: "$httpClient")
        }

        // ── $proxy ─────────────────────────────────────────────────
        // Injects a `$proxy` global object with a `.select(groupName,
        // optionName)` method that bridges to RoutingEngine's
        // `selectOption(inGroup:optionName:)` for dynamic proxy‑group
        // mutation from JavaScript.
        if let re = routingEngine {
            let proxyObj = JSValue(newObjectIn: context)!
            let selectBlock: @convention(block) (String, String) -> Void = {
                groupName, optionName in
                Task {
                    try? await re.selectOption(
                        inGroup: groupName, optionName: optionName
                    )
                }
            }
            proxyObj.setValue(
                unsafeBitCast(selectBlock, to: AnyObject.self),
                forProperty: "select"
            )
            global?.setValue(proxyObj, forProperty: "$proxy")
        }

        // ── Sanitise ───────────────────────────────────────────────
        global?.deleteProperty("XMLHttpRequest")
        global?.deleteProperty("fetch")
        global?.deleteProperty("WebSocket")
    }

    // ── $request / $response builders ──────────────────────────────

    private func buildRequestObject(in context: JSContext,
                                     request: ScriptHTTPRequest) -> JSValue {
        let obj = JSValue(newObjectIn: context)!
        obj.setValue(request.url, forProperty: "url")
        obj.setValue(request.method, forProperty: "method")
        obj.setValue(request.body, forProperty: "body")
        let h = JSValue(newObjectIn: context)!
        for (k, v) in request.headers { h.setValue(v, forProperty: k) }
        obj.setValue(h, forProperty: "headers")
        return obj
    }

    private func buildResponseObject(in context: JSContext,
                                      response: ScriptHTTPResponse) -> JSValue {
        let obj = JSValue(newObjectIn: context)!
        obj.setValue(response.status, forProperty: "status")
        obj.setValue(response.body, forProperty: "body")
        let h = JSValue(newObjectIn: context)!
        for (k, v) in response.headers { h.setValue(v, forProperty: k) }
        obj.setValue(h, forProperty: "headers")
        return obj
    }

    // MARK: - $httpClient Builder

    /// Constructs the `$httpClient` JS object with `get` and `post`
    /// methods.  Each method body is a native `@convention(block)`
    /// that spawns an async NIO HTTP request and later resolves the
    /// callback / Promise on the serial JavaScript queue.
    private func buildHTTPClientObject(
        in context: JSContext,
        config: ScriptConfiguration,
        generation: UInt64
    ) -> JSValue {

        let clientObj = JSValue(newObjectIn: context)!
        let maxBytes = config.httpClientMaxResponseBytes
        let timeoutSec = config.httpClientTimeoutSeconds
        let elg = Self.httpClientELG

        // ── Shared implementation for GET / POST ──────────────────
        func httpCall(method: String,
                      options: JSValue,
                      callback: JSValue?,
                      ctx: JSContext,
                      gen: UInt64) -> JSValue? {

            // --- Parse options ---
            let urlStr    = options.objectForKeyedSubscript("url")?.toString() ?? ""
            let bodyStr   = options.objectForKeyedSubscript("body")?.toString()
            let timeoutMs = options.objectForKeyedSubscript("timeout")?.toDouble()
            var reqHeaders: [String: String] = [:]
            if let hObj = options.objectForKeyedSubscript("headers"),
               !hObj.isUndefined,
               let dict = hObj.toDictionary() {
                for (k, v) in dict {
                    reqHeaders[String(describing: k)] = String(describing: v)
                }
            }

            // --- Validate ---
            guard !urlStr.isEmpty,
                  let parsedURL = URL(string: urlStr),
                  let host = parsedURL.host else {
                let errMsg = "Invalid URL: '\(urlStr)'"
                if let cb = callback, cb.isObject {
                    cb.call(withArguments: [errMsg,
                                            JSValue(nullIn: ctx)!,
                                            JSValue(nullIn: ctx)!])
                    return JSValue(undefinedIn: ctx)
                }
                return rejectPromise(in: ctx, message: errMsg)
            }

            // --- Request ID ---
            let requestID = UUID().uuidString

            // --- Store callback / Promise references ---
            let resolveRef: JSValue?
            let rejectRef: JSValue?
            let promiseValue: JSValue?

            if let cb = callback, cb.isObject {
                // Callback mode
                resolveRef = nil
                rejectRef  = nil
                promiseValue = nil
                let entry = PendingHTTPRequest(
                    generation: gen, context: ctx,
                    callback: cb, resolve: nil, reject: nil)
                pendingLock.withLock {
                    pendingHTTPRequests[requestID] = entry
                    pendingHTTPCallbackCount &+= 1
                }
            } else {
                // Promise mode — construct { resolve, reject } in JS
                let pm = buildPromiseWrapper(in: ctx)
                resolveRef   = pm.resolve
                rejectRef    = pm.reject
                promiseValue = pm.promise
                let entry = PendingHTTPRequest(
                    generation: gen, context: ctx,
                    callback: nil, resolve: resolveRef, reject: rejectRef)
                pendingLock.withLock {
                    pendingHTTPRequests[requestID] = entry
                }
                // Promise is returned synchronously; the poll loop
                // will drain microtasks so they resolve naturally.
            }

            // --- Kick off NIO HTTP request ---
            let rawTimeout = timeoutMs.map { $0 / 1000.0 } ?? timeoutSec
            let reqTimeout = rawTimeout.isFinite ? max(1.0, rawTimeout) : timeoutSec
            let useTLS = parsedURL.scheme?.lowercased() == "https"
            let port = parsedURL.port ?? (useTLS ? 443 : 80)
            let path = (parsedURL.path.isEmpty ? "/" : parsedURL.path)
                + (parsedURL.query.map { "?\($0)" } ?? "")

            // Capture only Sendable values for the NIO closure.
            let capture = HTTPRequestCapture(
                requestID: requestID,
                generation: gen,
                host: host,
                port: port,
                useTLS: useTLS,
                method: method,
                path: path,
                headers: reqHeaders,
                body: bodyStr,
                timeout: reqTimeout,
                maxResponseBytes: maxBytes
            )

            elg.next().submit {
                performHTTPRequest(capture: capture) { result in
                    self.resolveHTTPRequest(result)
                }
            }.whenFailure { err in
                self.resolveHTTPRequest(HTTPClientResult(
                    requestID: requestID, generation: gen,
                    error: "EventLoop rejected: \(err.localizedDescription)",
                    status: 0, headers: [:], body: ""))
            }

            return promiseValue
        }

        // ── $httpClient.get ────────────────────────────────────────
        let getBlock: @convention(block) (JSValue, JSValue) -> JSValue? = {
            options, callback in
            return httpCall(method: "GET", options: options,
                            callback: callback, ctx: context, gen: generation)
        }
        clientObj.setValue(unsafeBitCast(getBlock, to: AnyObject.self),
                           forProperty: "get")

        // ── $httpClient.post ───────────────────────────────────────
        let postBlock: @convention(block) (JSValue, JSValue) -> JSValue? = {
            options, callback in
            return httpCall(method: "POST", options: options,
                            callback: callback, ctx: context, gen: generation)
        }
        clientObj.setValue(unsafeBitCast(postBlock, to: AnyObject.self),
                           forProperty: "post")

        return clientObj
    }

    /// Resolves (or rejects) a pending `$httpClient` request.
    /// Safe to call from any thread — `JSVirtualMachine`'s internal
    /// lock serialises all JSValue access.
    private func resolveHTTPRequest(_ result: HTTPClientResult) {
        let pending = pendingLock.withLock {
            pendingHTTPRequests.removeValue(forKey: result.requestID)
        }
        guard let pending, pending.generation == result.generation else {
            return
        }

        let hadCallback = pending.callback?.isObject ?? false
        if hadCallback {
            pendingLock.withLock { pendingHTTPCallbackCount = max(0, pendingHTTPCallbackCount - 1) }
        }

        let ctx = pending.context

        if let error = result.error {
            let jsError = JSValue(object: error, in: ctx)!
            if let cb = pending.callback, cb.isObject {
                cb.call(withArguments: [jsError, JSValue(nullIn: ctx)!, JSValue(nullIn: ctx)!])
            } else if let reject = pending.reject, reject.isObject {
                reject.call(withArguments: [jsError])
            }
            return
        }

        // Success path — build { status, headers } response object
        let respObj = JSValue(newObjectIn: ctx)!
        respObj.setValue(result.status, forProperty: "status")
        let hObj = JSValue(newObjectIn: ctx)!
        for (k, v) in result.headers { hObj.setValue(v, forProperty: k) }
        respObj.setValue(hObj, forProperty: "headers")

        let dataStr = JSValue(object: result.body, in: ctx)!

        if let cb = pending.callback, cb.isObject {
            cb.call(withArguments: [JSValue(nullIn: ctx)!, respObj, dataStr])
        } else if let resolve = pending.resolve, resolve.isObject {
            let valueObj = JSValue(newObjectIn: ctx)!
            valueObj.setValue(respObj, forProperty: "response")
            valueObj.setValue(dataStr, forProperty: "data")
            resolve.call(withArguments: [valueObj])
        }
    }

    // ── Unified Completion Poll ─────────────────────────────────────

    /// Polls until all asynchronous work is done: pending HTTP
    /// callbacks have fired AND JS microtasks (Promise reactions)
    /// have been drained.  Runs on the serial JavaScript queue.
    private func awaitCompletion(context: JSContext,
                                  timeout: TimeInterval) throws {
        let deadline = DispatchTime.now() + timeout
        while true {
            // Drain JS microtasks — `evaluateScript` processes any
            // pending Promise reactions / `.then()` callbacks.
            // Run multiple iterations since one microtask drain may
            // schedule additional microtasks.
            for _ in 0..<5 {
                _ = context.evaluateScript("")
            }

            let remainingCallbacks = pendingLock.withLock { pendingHTTPCallbackCount }
            if remainingCallbacks <= 0 {
                // No pending callbacks — but are there pending
                // Promise‑mode HTTP requests?  Those don't increment
                // the callback count but still hold JS references.
                let pendingPromises = pendingLock.withLock { pendingHTTPRequests.isEmpty }
                if pendingPromises { break }
            }

            if DispatchTime.now() > deadline {
                throw JavaScriptPluginError.timeout
            }
            Thread.sleep(forTimeInterval: 0.005)
        }
    }

    // MARK: - Promise Helpers

    /// Creates a JS Promise with native resolve / reject handles.
    private func buildPromiseWrapper(in ctx: JSContext)
        -> (promise: JSValue, resolve: JSValue, reject: JSValue) {
        // We evaluate a small JS snippet that constructs a Promise and
        // captures resolve / reject in outer variables.
        ctx.evaluateScript("""
            var __swiftlet_promise_resolve, __swiftlet_promise_reject;
            var __swiftlet_promise = new Promise(function(res, rej) {
                __swiftlet_promise_resolve = res;
                __swiftlet_promise_reject = rej;
            });
            """)
        let promise = ctx.evaluateScript("__swiftlet_promise")!
        let resolve = ctx.evaluateScript("__swiftlet_promise_resolve")!
        let reject  = ctx.evaluateScript("__swiftlet_promise_reject")!
        // Clean up the temporary variables so they don't leak.
        ctx.evaluateScript("""
            delete __swiftlet_promise_resolve;
            delete __swiftlet_promise_reject;
            delete __swiftlet_promise;
            """)
        return (promise, resolve, reject)
    }

    /// Returns a rejected Promise for immediate error return.
    private func rejectPromise(in ctx: JSContext, message: String) -> JSValue {
        let factory = ctx.evaluateScript("""
            (function(m) { return Promise.reject(new Error(m)); })
            """)
        return factory!.call(withArguments: [JSValue(object: message, in: ctx)!])!
    }

    // MARK: - Response Extraction

    private func extractResponse(from context: JSContext) -> ScriptHTTPResponse {
        guard let global = context.globalObject,
              let jsResp = global.objectForKeyedSubscript("$response"),
              !jsResp.isUndefined else { return ScriptHTTPResponse() }
        let status: Int = {
            if let sv = jsResp.objectForKeyedSubscript("status"), !sv.isUndefined {
                return Int(sv.toInt32())
            }
            return 200
        }()
        let body = jsResp.objectForKeyedSubscript("body")?.toString() ?? ""
        var headers: [String: String] = [:]
        if let hObj = jsResp.objectForKeyedSubscript("headers"), !hObj.isUndefined,
           let dict = hObj.toDictionary() {
            for (k, v) in dict {
                headers[String(describing: k)] = String(describing: v)
            }
        }
        return ScriptHTTPResponse(status: status, headers: headers, body: body)
    }

}

// MARK: - Convenience

extension ScriptHTTPResponse {
    public static func withStatus(_ status: Int) -> ScriptHTTPResponse {
        ScriptHTTPResponse(status: status)
    }
}

// MARK: - HTTP Request Capture (Sendable)

/// Captures all parameters needed to perform an HTTP request on the
/// NIO event loop.  Fully `Sendable` — no JS references cross the
/// thread boundary.
private struct HTTPRequestCapture: Sendable {
    let requestID: String
    let generation: UInt64
    let host: String
    let port: Int
    let useTLS: Bool
    let method: String
    let path: String
    let headers: [String: String]
    let body: String?
    let timeout: Double
    let maxResponseBytes: Int
}

// MARK: - NIO HTTP Request Engine

/// Performs a single HTTP/1.1 request on a NIO `ClientBootstrap` and
/// delivers the result via `completion` on an arbitrary thread.
///
/// This function is *only* called from a NIO event loop via `.submit`.
private func performHTTPRequest(
    capture: HTTPRequestCapture,
    completion: @escaping @Sendable (HTTPClientResult) -> Void
) {
    let safeTimeout = capture.timeout.isFinite && capture.timeout > 0
        ? Int64(capture.timeout) : 10
    let bootstrap = ClientBootstrap(group: JavaScriptPluginExecutor.httpClientELG)
        .channelOption(ChannelOptions.socketOption(.so_reuseaddr), value: 1)
        .connectTimeout(TimeAmount.seconds(safeTimeout))

    let host = capture.host
    let port = capture.port
    let path = capture.path.isEmpty ? "/" : capture.path

    // ── Build HTTP request bytes ───────────────────────────────────
    var rawRequest = "\(capture.method) \(path) HTTP/1.1\r\n"
    rawRequest += "Host: \(host)\r\n"
    rawRequest += "User-Agent: SwiftletCoreExpand/1.0\r\n"
    rawRequest += "Accept: */*\r\n"
    for (key, value) in capture.headers {
        rawRequest += "\(key): \(value)\r\n"
    }
    rawRequest += "Connection: close\r\n"
    if let body = capture.body {
        rawRequest += "Content-Length: \(body.utf8.count)\r\n"
    }
    rawRequest += "\r\n"
    if let body = capture.body {
        rawRequest += body
    }
    let requestData = rawRequest  // immutable copy for Sendable capture

    // ── Connect ────────────────────────────────────────────────────
    let connectFuture = bootstrap.connect(host: host, port: port)

    connectFuture.whenComplete { connectResult in
        switch connectResult {
        case .failure(let error):
            completion(HTTPClientResult(
                requestID: capture.requestID, generation: capture.generation,
                error: "Connection failed: \(error.localizedDescription)",
                status: 0, headers: [:], body: ""))

        case .success(let channel):
            // ── Install response accumulator FIRST (before sending,
            //     so it sees all inbound data) ──────────────────────
            channel.pipeline.addHandler(
                RawHTTPResponseAccumulator(
                    requestID: capture.requestID,
                    generation: capture.generation,
                    maxBytes: capture.maxResponseBytes,
                    completion: completion
                ),
                name: "httpAccumulator"
            ).flatMap { () -> EventLoopFuture<Void> in
                // ── Send request ───────────────────────────────────
                var buf = channel.allocator.buffer(capacity: requestData.utf8.count)
                buf.writeString(requestData)
                return channel.writeAndFlush(buf)
            }.whenFailure { error in
                completion(HTTPClientResult(
                    requestID: capture.requestID, generation: capture.generation,
                    error: "Pipeline error: \(error.localizedDescription)",
                    status: 0, headers: [:], body: ""))
            }
        }
    }
}

// MARK: - Raw HTTP Response Accumulator

/// Minimal `ChannelInboundHandler` that reads the raw HTTP/1.1 response
/// from the wire, parses status + headers, and invokes `completion`.
private final class RawHTTPResponseAccumulator: ChannelInboundHandler,
                                                  @unchecked Sendable {
    typealias InboundIn = ByteBuffer

    private let requestID: String
    private let generation: UInt64
    private let maxBytes: Int
    private let completion: @Sendable (HTTPClientResult) -> Void

    private var accumulated = ByteBuffer()
    private var done = false

    init(requestID: String, generation: UInt64, maxBytes: Int,
         completion: @escaping @Sendable (HTTPClientResult) -> Void) {
        self.requestID = requestID
        self.generation = generation
        self.maxBytes = maxBytes
        self.completion = completion
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        guard !done else { return }
        var buf = unwrapInboundIn(data)
        accumulated.writeBuffer(&buf)

        if accumulated.readableBytes > maxBytes {
            done = true
            completion(HTTPClientResult(
                requestID: requestID, generation: generation,
                error: "Response body exceeds \(maxBytes) bytes",
                status: 0, headers: [:], body: ""))
            context.close(promise: nil)
            return
        }
    }

    func channelInactive(context: ChannelHandlerContext) {
        guard !done else { return }
        done = true
        deliverParsed()
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        guard !done else { return }
        done = true
        completion(HTTPClientResult(
            requestID: requestID, generation: generation,
            error: "\(error)", status: 0, headers: [:], body: ""))
        context.close(promise: nil)
    }

    private func deliverParsed() {
        guard let respString = accumulated.getString(
            at: 0, length: accumulated.readableBytes) else {
            completion(HTTPClientResult(
                requestID: requestID, generation: generation,
                error: "Empty response", status: 0, headers: [:], body: ""))
            return
        }

        // ── Parse HTTP/1.1 response ────────────────────────────────
        var lines = respString.components(separatedBy: "\r\n")
        guard let statusLine = lines.first,
              statusLine.hasPrefix("HTTP/") else {
            completion(HTTPClientResult(
                requestID: requestID, generation: generation,
                error: "Malformed response: \(respString.prefix(80))",
                status: 0, headers: [:], body: ""))
            return
        }

        // Status code: "HTTP/1.1 200 OK" → 200
        let statusParts = statusLine.components(separatedBy: " ")
        let status = statusParts.count >= 2 ? (Int(statusParts[1]) ?? 0) : 0
        lines.removeFirst()

        // Parse headers
        var headers: [String: String] = [:]
        var headerEnd = 0
        for (i, line) in lines.enumerated() {
            if line.isEmpty { headerEnd = i; break }
            let parts = line.components(separatedBy: ": ")
            if parts.count >= 2 {
                headers[parts[0].lowercased()] = parts.dropFirst().joined(separator: ": ")
            }
        }

        // Body is everything after the blank line
        let bodyStart = lines.index(0, offsetBy: headerEnd + 1,
                                     limitedBy: lines.endIndex) ?? lines.endIndex
        let body = bodyStart < lines.endIndex
            ? lines[bodyStart...].joined(separator: "\r\n")
            : ""

        completion(HTTPClientResult(
            requestID: requestID, generation: generation,
            error: nil, status: status, headers: headers, body: body))
    }
}
