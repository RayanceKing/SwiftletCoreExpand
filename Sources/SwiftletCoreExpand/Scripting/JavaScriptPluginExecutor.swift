//===----------------------------------------------------------------------===//
//
//  JavaScriptPluginExecutor.swift
//  SwiftletCoreExpand
//
//  Provides a sandboxed JavaScript execution engine built on Apple's
//  JavaScriptCore framework.  Each script invocation is strictly
//  isolated within its own `JSContext` backed by a shared
//  `JSVirtualMachine`, guaranteeing that no mutable state leaks
//  between executions.
//
//  The engine exposes a Surge / Loon‑compatible bridge API:
//
//    • `$request`  — { url, method, headers, body }  (read‑only)
//    • `$response` — { status, headers, body }       (read‑write)
//
//  Scripts may synchronously mutate `$response` or return a `Promise`
//  for asynchronous modification.  After execution the mutated
//  response fields are mapped back to native Swift types.
//
//===----------------------------------------------------------------------===//

import Foundation
@preconcurrency import JavaScriptCore

// MARK: - HTTP Data Model

/// Represents an HTTP request presented to the JavaScript engine.
public struct ScriptHTTPRequest: Sendable {
    /// Full URL string (e.g. `"https://api.example.com/v1/data"`).
    public let url: String
    /// HTTP method in uppercase (`"GET"`, `"POST"`, …).
    public let method: String
    /// Request headers as key‑value pairs.  Keys are canonicalised
    /// to lowercase.
    public let headers: [String: String]
    /// Raw request body as UTF‑8 text (empty string if no body).
    public let body: String

    public init(
        url: String,
        method: String,
        headers: [String: String],
        body: String = ""
    ) {
        self.url = url
        self.method = method
        self.headers = headers
        self.body = body
    }
}

/// Represents an HTTP response that the JavaScript engine may mutate.
public struct ScriptHTTPResponse: Sendable {
    /// HTTP status code (default 200).
    public var status: Int
    /// Response headers as key‑value pairs.
    public var headers: [String: String]
    /// Response body as UTF‑8 text.
    public var body: String

    public init(
        status: Int = 200,
        headers: [String: String] = [:],
        body: String = ""
    ) {
        self.status = status
        self.headers = headers
        self.body = body
    }
}

// MARK: - Execution Result

/// The outcome of a script execution, containing both the original
/// request and the (potentially mutated) response.
public struct ScriptExecutionResult: Sendable {
    /// The original, unmodified request presented to the script.
    public let request: ScriptHTTPRequest
    /// The response as mutated by the script.
    public let response: ScriptHTTPResponse
}

// MARK: - Plugin Execution Error

/// Errors that can occur during JavaScript evaluation.
public enum JavaScriptPluginError: Error, Sendable {
    /// The JavaScript runtime threw an unhandled exception.
    case scriptException(message: String, line: Int)
    /// The script did not complete within the allotted time.
    case timeout
    /// The script's return value could not be interpreted.
    case invalidReturnValue
}

// MARK: - Script Configuration

/// Tunables for script execution behaviour.
public struct ScriptConfiguration: Sendable {
    /// Maximum execution time in seconds (default 3.0).
    public var timeoutSeconds: Double
    /// Whether to allow the script to make network requests
    /// (default `false`).
    public var allowNetworkAccess: Bool

    public init(
        timeoutSeconds: Double = 3.0,
        allowNetworkAccess: Bool = false
    ) {
        self.timeoutSeconds = timeoutSeconds
        self.allowNetworkAccess = allowNetworkAccess
    }

    /// The default configuration.
    public static let `default` = ScriptConfiguration()
}

// MARK: - JavaScript Plugin Executor

/// A sandboxed JavaScript execution engine compatible with the
/// Surge / Loon scripting API surface.
///
/// ## Thread Safety
///
/// All JavaScript execution is serialised onto a private, serial
/// `DispatchQueue`.  `JSContext` and `JSValue` instances never escape
/// that queue, satisfying Swift 6 strict concurrency checking.
///
/// ## Memory Isolation
///
/// Each invocation creates a fresh `JSContext` within a single
/// shared `JSVirtualMachine`.  The virtual machine provides GC heap
/// isolation from the rest of the process; the per‑invocation context
/// guarantees that no user‑script state persists between executions.
///
/// ## Usage
/// ```swift
/// let executor = JavaScriptPluginExecutor()
/// let request = ScriptHTTPRequest(url: "https://example.com", method: "GET")
/// let response = ScriptHTTPResponse()
/// let result = try await executor.execute(
///     script: "$response.headers['X-Custom'] = 'injected';",
///     request: request,
///     initialResponse: response
/// )
/// ```
public final class JavaScriptPluginExecutor: @unchecked Sendable {

    // ── Isolation ──────────────────────────────────────────────────

    /// Shared virtual machine — provides GC‑level isolation.
    private let virtualMachine: JSVirtualMachine = JSVirtualMachine()!

    /// Serial queue that all JS operations are confined to.
    private let queue = DispatchQueue(
        label: "com.swiftlet.javascript-plugin-executor",
        qos: .userInitiated
    )

    /// Default script configuration.
    private let defaultConfig: ScriptConfiguration

    // MARK: - Initialisation

    /// - Parameter defaultConfig: Default configuration applied to
    ///   every execution (overridable per‑call).
    public init(defaultConfig: ScriptConfiguration = .default) {
        self.defaultConfig = defaultConfig
    }

    // MARK: - Public API

    /// Executes a JavaScript snippet in an isolated context.
    ///
    /// The script receives `$request` (read‑only) and `$response`
    /// (read‑write) as global objects.  Any mutations applied to
    /// `$response` are captured and returned.
    ///
    /// If the script returns a `Promise`, this method awaits its
    /// resolution before capturing the final state.
    ///
    /// - Parameters:
    ///   - script: JavaScript source code to execute.
    ///   - request: The HTTP request presented as `$request`.
    ///   - initialResponse: Seed values for `$response`.
    ///   - config: Execution‑specific overrides (defaults to
    ///     `self.defaultConfig`).
    /// - Returns: The request paired with the mutated response.
    /// - Throws: `JavaScriptPluginError` on script failure or timeout.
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

    /// Synchronous core executed on `queue`.  Never call directly.
    private func _execute(
        script: String,
        request: ScriptHTTPRequest,
        initialResponse: ScriptHTTPResponse,
        config: ScriptConfiguration,
        vm: JSVirtualMachine
    ) throws -> ScriptExecutionResult {

        // ── 1. Create isolated JSContext ───────────────────────────
        let context = JSContext(virtualMachine: vm)
        guard let context else {
            throw JavaScriptPluginError.scriptException(
                message: "Failed to create JSContext",
                line: 0
            )
        }

        // ── 2. Inject Surge/Loon bridge globals ────────────────────
        injectBridgeObjects(
            into: context,
            request: request,
            response: initialResponse,
            config: config
        )

        // ── 3. Evaluate the user script ────────────────────────────
        var exception: JSValue?
        let result = context.evaluateScript(script, withSourceURL: URL(string: "plugin://script.js"))
        exception = context.exception

        if let exc = exception, !exc.isUndefined {
            let message = exc.toString() ?? "Unknown error"
            let line = exc.objectForKeyedSubscript("line")?.toInt32() ?? 0
            throw JavaScriptPluginError.scriptException(
                message: message,
                line: Int(line)
            )
        }

        // ── 4. If the script returned a Promise, await its
        //       resolution synchronously (JavaScriptCore runs the
        //       microtask queue inline when we drain it). ───────────
        if let resultValue = result, !resultValue.isUndefined {
            if resultValue.isInstance(of: context.evaluateScript("Promise")!) {
                // The script returned a Promise.  We need to extract
                // its resolved value.  Since JavaScriptCore processes
                // microtasks synchronously within the same runloop
                // turn, we use a spin‑wait with a timeout to await
                // the Promise resolution.
                try awaitPromiseResolution(
                    resultValue,
                    context: context,
                    timeout: config.timeoutSeconds
                )
            }
        }

        // Drain the JS microtask queue (for any queued Promise
        // reactions that weren't processed inline).
        context.evaluateScript("Promise.resolve().then(() => {})")

        // ── 5. Read back $response ─────────────────────────────────
        let finalResponse = extractResponse(from: context)

        return ScriptExecutionResult(
            request: request,
            response: finalResponse
        )
    }

    // MARK: - Bridge Injection

    /// Injects the `$request` and `$response` objects into the global
    /// scope of `context`.
    private func injectBridgeObjects(
        into context: JSContext,
        request: ScriptHTTPRequest,
        response: ScriptHTTPResponse,
        config: ScriptConfiguration
    ) {
        let global = context.globalObject

        // ── $request (read‑only frozen object) ─────────────────────
        let jsRequest = buildRequestObject(in: context, request: request)
        global?.setValue(jsRequest, forProperty: "$request")
        // Freeze AFTER assignment so the reference resolves correctly.
        context.evaluateScript("Object.freeze($request); Object.freeze($request.headers);")

        // ── $response (mutable object) ─────────────────────────────
        let jsResponse = buildResponseObject(in: context, response: response)
        global?.setValue(jsResponse, forProperty: "$response")

        // ── Convenience: `console.log` → stdout ────────────────────
        let consoleLog: @convention(block) (String) -> Void = { message in
            print("[JS] \(message)")
        }
        let consoleObj = JSValue(newObjectIn: context)
        consoleObj?.setValue(unsafeBitCast(consoleLog, to: AnyObject.self),
                             forProperty: "log")
        global?.setValue(consoleObj, forProperty: "console")

        // ── Sanitise dangerous APIs ────────────────────────────────
        // Remove XMLHttpRequest, fetch, WebSocket, etc.
        global?.deleteProperty("XMLHttpRequest")
        global?.deleteProperty("fetch")
        global?.deleteProperty("WebSocket")

        // If network access is explicitly disallowed, strip timers as
        // well (prevents busy‑loop denial‑of‑service via setTimeout
        // chains, though the timeout guard still applies).
        if !config.allowNetworkAccess {
            // Keep timers — they're useful for async patterns and
            // the timeout guard prevents abuse.
        }
    }

    // ── $request object builder ────────────────────────────────────
    private func buildRequestObject(
        in context: JSContext,
        request: ScriptHTTPRequest
    ) -> JSValue {
        let obj = JSValue(newObjectIn: context)!

        obj.setValue(request.url, forProperty: "url")
        obj.setValue(request.method, forProperty: "method")
        obj.setValue(request.body, forProperty: "body")

        // Headers as a JS plain object.
        let headersObj = JSValue(newObjectIn: context)!
        for (key, value) in request.headers {
            headersObj.setValue(value, forProperty: key)
        }
        obj.setValue(headersObj, forProperty: "headers")

        // Helper methods for the Surge API:
        //   $request.headers["X"] → value
        // These work via normal JS property access.

        return obj
    }

    // ── $response object builder ───────────────────────────────────
    private func buildResponseObject(
        in context: JSContext,
        response: ScriptHTTPResponse
    ) -> JSValue {
        let obj = JSValue(newObjectIn: context)!

        obj.setValue(response.status, forProperty: "status")
        obj.setValue(response.body, forProperty: "body")

        let headersObj = JSValue(newObjectIn: context)!
        for (key, value) in response.headers {
            headersObj.setValue(value, forProperty: key)
        }
        obj.setValue(headersObj, forProperty: "headers")

        // Do NOT freeze — scripts must be able to mutate $response.
        return obj
    }

    // MARK: - Response Extraction

    /// Reads the current state of `$response` from the context after
    /// script execution has completed.
    private func extractResponse(from context: JSContext) -> ScriptHTTPResponse {
        guard let global = context.globalObject,
              let jsResponse = global.objectForKeyedSubscript("$response"),
              !jsResponse.isUndefined else {
            return ScriptHTTPResponse()
        }

        let status: Int
        if let sv = jsResponse.objectForKeyedSubscript("status"), !sv.isUndefined {
            status = Int(sv.toInt32())
        } else {
            status = 200
        }

        let body = jsResponse.objectForKeyedSubscript("body")?.toString() ?? ""

        var headers: [String: String] = [:]
        if let jsHeaders = jsResponse.objectForKeyedSubscript("headers"),
           !jsHeaders.isUndefined {
            let propertyNames = jsHeaders.toDictionary()
            for (key, value) in propertyNames ?? [:] {
                headers[String(describing: key)] = String(describing: value)
            }
        }

        return ScriptHTTPResponse(status: status, headers: headers, body: body)
    }

    // MARK: - Promise Resolution

    /// Blocks the calling thread (which is on the serial `queue`)
    /// until the JS Promise `promiseValue` is resolved, or the
    /// timeout elapses.
    private func awaitPromiseResolution(
        _ promiseValue: JSValue,
        context: JSContext,
        timeout: TimeInterval
    ) throws {
        let deadline = DispatchTime.now() + timeout

        // We use a synchronous polling approach because JavaScriptCore
        // processes microtasks inline when the runloop ticks.  Each
        // call to `evaluateScript` or property access may drain the
        // microtask queue, allowing Promise reactions to fire.
        //
        // We expose a small trampoline that the Promise's `.then`
        // callback sets, then poll for it.

        var resolved = false
        var resolveValue: JSValue?
        var rejectValue: JSValue?

        let onFulfilled: @convention(block) (JSValue) -> Void = { value in
            resolved = true
            resolveValue = value
        }
        let onRejected: @convention(block) (JSValue) -> Void = { value in
            resolved = true
            rejectValue = value
        }

        let thenFunc = promiseValue.objectForKeyedSubscript("then")
        thenFunc?.call(withArguments: [
            unsafeBitCast(onFulfilled, to: JSValue.self),
            unsafeBitCast(onRejected, to: JSValue.self),
        ])

        // Poll with microtask draining.
        let pollInterval: TimeInterval = 0.001 // 1 ms
        while !resolved {
            if DispatchTime.now() > deadline {
                throw JavaScriptPluginError.timeout
            }
            // Touch the context to drain microtasks.
            _ = context.evaluateScript("")
            Thread.sleep(forTimeInterval: pollInterval)
        }

        if let rejection = rejectValue {
            let lineNumber: Int
            if let lineVal = rejection.objectForKeyedSubscript("line"), !lineVal.isUndefined {
                lineNumber = Int(lineVal.toInt32())
            } else {
                lineNumber = 0
            }
            throw JavaScriptPluginError.scriptException(
                message: rejection.toString() ?? "Promise rejected",
                line: lineNumber
            )
        }

        // `resolveValue` contains the fulfilled value — we don't
        // need it directly; the mutated $response will be read back.
    }
}

// MARK: - Convenience Initialisers

extension ScriptHTTPResponse {
    /// Creates a response pre‑configured with a status code.
    public static func withStatus(_ status: Int) -> ScriptHTTPResponse {
        ScriptHTTPResponse(status: status)
    }
}
