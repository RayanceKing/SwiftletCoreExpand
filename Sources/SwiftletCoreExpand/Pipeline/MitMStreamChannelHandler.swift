//===----------------------------------------------------------------------===//
//
//  MitMStreamChannelHandler.swift
//  SwiftletCoreExpand
//
//  A SwiftNIO `ChannelInboundHandler` that intercepts TLS ClientHello
//  messages, extracts the Server Name Indication (SNI), and dynamically
//  reconfigures the channel pipeline to perform TLS termination with a
//  forged certificate, followed by HTTP request/response decoding.
//
//===----------------------------------------------------------------------===//

@preconcurrency import NIOCore
@preconcurrency import NIOHTTP1
@preconcurrency import NIOSSL
import Foundation
@preconcurrency import Security

// MARK: - TLS Record & ClientHello Primitives

/// Raw constants for parsing TLS 1.2 / 1.3 wire‑format records.
private enum TLSRecord {
    static let contentTypeHandshake: UInt8    = 0x16
    static let handshakeTypeClientHello: UInt8 = 0x01
    static let sniExtensionType: UInt16        = 0x0000
    static let recordHeaderSize                = 5
    static let handshakeHeaderSize             = 4
}

// MARK: - SNI Extraction Result

/// The parsed outcome of a TLS ClientHello peek.
public enum MitMSNIResult: Sendable {
    case sni(String)
    case needMoreData
    case notApplicable
}

// MARK: - SNI Parser

/// Zero‑copy SNI extractor that operates on raw `ByteBuffer` views.
private enum SNIParser {

    static func parse(_ buffer: inout ByteBuffer) -> MitMSNIResult {
        // ── 1. TLS Record Layer ────────────────────────────────────
        guard let recordType: UInt8 = buffer.getInteger(at: 0),
              recordType == TLSRecord.contentTypeHandshake else {
            return .notApplicable
        }
        guard let recordLength: UInt16 = buffer.getInteger(at: 3) else {
            return .needMoreData
        }
        let recordEnd = TLSRecord.recordHeaderSize + Int(recordLength)
        guard buffer.readableBytes >= recordEnd else { return .needMoreData }

        // ── 2. Handshake Header ────────────────────────────────────
        let hsOffset = TLSRecord.recordHeaderSize
        guard let hsType: UInt8 = buffer.getInteger(at: hsOffset),
              hsType == TLSRecord.handshakeTypeClientHello else {
            return .notApplicable
        }
        guard let hsLen24: UInt32 = buffer.getInteger(at: hsOffset + 1) else {
            return .needMoreData
        }
        let hsLength = Int(hsLen24 & 0x00FF_FFFF)
        let clientHelloEnd = hsOffset + TLSRecord.handshakeHeaderSize + hsLength

        // ── 3. Skip fixed ClientHello fields ───────────────────────
        var cursor = hsOffset + TLSRecord.handshakeHeaderSize
        cursor += 2   // ClientVersion
        cursor += 32  // Random
        guard let sidLen: UInt8 = buffer.getInteger(at: cursor) else { return .needMoreData }
        cursor += 1 + Int(sidLen)
        guard let csLen: UInt16 = buffer.getInteger(at: cursor) else { return .needMoreData }
        cursor += 2 + Int(csLen)
        guard let cmLen: UInt8 = buffer.getInteger(at: cursor) else { return .needMoreData }
        cursor += 1 + Int(cmLen)

        if cursor >= clientHelloEnd { return .notApplicable }

        // ── 4. Scan Extensions ─────────────────────────────────────
        guard let extLen: UInt16 = buffer.getInteger(at: cursor) else { return .needMoreData }
        cursor += 2
        let extensionsEnd = min(cursor + Int(extLen), clientHelloEnd)

        while cursor + 4 <= extensionsEnd {
            guard let extType: UInt16 = buffer.getInteger(at: cursor),
                  let extDataLen: UInt16 = buffer.getInteger(at: cursor + 2) else {
                return .needMoreData
            }
            cursor += 4

            if extType == TLSRecord.sniExtensionType {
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

// MARK: - Private Key PKCS#8 Export Helper

/// Wraps a raw EC / RSA private key in PKCS#8 DER encoding so that
/// NIOSSL / BoringSSL can import it.
private enum PKCS8Encoder {

    static func wrapECPrivateKey(rawScalar: Data) -> Data {
        let version1    = ASN1.INTEGER(1)
        let privOctets  = ASN1.OCTET_STRING(rawScalar)

        // parameters [0] EXPLICIT OID secp256r1
        let paramsOID = ASN1.OID("1.2.840.10045.3.1.7")
        let paramsTag: UInt8 = 0xA0
        var paramsWrapper = Data([paramsTag])
        paramsWrapper.append(ASN1.encodeLength(paramsOID.count))
        paramsWrapper.append(paramsOID)

        let ecPrivateKey = ASN1.SEQUENCE([version1, privOctets, paramsWrapper])

        let version0    = ASN1.INTEGER(0)
        let algorithmID = ASN1.SEQUENCE([
            ASN1.OID("1.2.840.10045.2.1"),  // ecPublicKey
            ASN1.OID("1.2.840.10045.3.1.7"), // secp256r1
        ])
        let wrappedKey = ASN1.OCTET_STRING(ecPrivateKey)

        return ASN1.SEQUENCE([version0, algorithmID, wrappedKey])
    }

    static func wrapRSAPrivateKey(rawPKCS1: Data) -> Data {
        let version0    = ASN1.INTEGER(0)
        let algorithmID = ASN1.SEQUENCE([
            ASN1.OID("1.2.840.113549.1.1.1"), // rsaEncryption
            ASN1.NULL(),
        ])
        let wrappedKey = ASN1.OCTET_STRING(rawPKCS1)
        return ASN1.SEQUENCE([version0, algorithmID, wrappedKey])
    }
}

// ── Minimal ASN.1 helpers (fileprivate to this compilation unit) ────
private enum ASN1 {
    fileprivate static func encodeLength(_ len: Int) -> Data {
        if len < 0x80 { return Data([UInt8(len)]) }
        var bytes = [UInt8]()
        var remaining = len
        while remaining > 0 {
            bytes.insert(UInt8(remaining & 0xFF), at: 0)
            remaining >>= 8
        }
        return Data([0x80 | UInt8(bytes.count)]) + Data(bytes)
    }
    fileprivate static func tlv(_ tag: UInt8, _ content: Data) -> Data {
        var d = Data([tag])
        d.append(encodeLength(content.count))
        d.append(content)
        return d
    }
    fileprivate static func tlv(_ tag: UInt8, _ children: [Data]) -> Data {
        tlv(tag, children.reduce(into: Data()) { $0.append($1) })
    }
    fileprivate static func INTEGER(_ value: UInt64) -> Data {
        var v = value.bigEndian
        let d = withUnsafeBytes(of: &v) { Data($0) }
        let trimmed = d.drop { $0 == 0x00 }
        if trimmed.isEmpty { return tlv(0x02, Data([0x00])) }
        var bytes = Data(trimmed)
        if let first = bytes.first, (first & 0x80) != 0 { bytes.insert(0x00, at: 0) }
        return tlv(0x02, bytes)
    }
    fileprivate static func INTEGER(_ value: Data) -> Data {
        var bytes = value
        while bytes.count > 1, bytes.first == 0x00 { bytes.removeFirst() }
        if let first = bytes.first, (first & 0x80) != 0 { bytes.insert(0x00, at: 0) }
        return tlv(0x02, bytes)
    }
    fileprivate static func OCTET_STRING(_ bytes: Data) -> Data { tlv(0x04, bytes) }
    fileprivate static func NULL() -> Data { tlv(0x05, Data()) }
    fileprivate static func OID(_ dotted: String) -> Data {
        let comps = dotted.split(separator: ".").compactMap { UInt64($0) }
        var enc = Data([UInt8(comps[0] * 40 + comps[1])])
        for c in comps.dropFirst(2) {
            var stack = [UInt8]()
            var v = c
            repeat { stack.insert(UInt8(v & 0x7F) | (stack.isEmpty ? 0 : 0x80), at: 0); v >>= 7 } while v > 0
            enc.append(contentsOf: stack)
        }
        return tlv(0x06, enc)
    }
    fileprivate static func BIT_STRING(_ bytes: Data) -> Data {
        tlv(0x03, Data([0x00]) + bytes)
    }
    fileprivate static func SEQUENCE(_ children: [Data]) -> Data { tlv(0x30, children) }
}

// MARK: - Pipeline Reconfiguration

/// Describes which action to take after SNI inspection.
public enum MitMPipelineAction: Sendable {
    case intercept(host: String)
    case bypass
}

/// A policy delegate that decides, for a given SNI hostname, whether
/// to intercept the connection.
public protocol MitMPolicy: Sendable {
    func shouldIntercept(host: String) async -> MitMPipelineAction
}

// MARK: - MitM Stream Channel Handler

/// A `ChannelInboundHandler` that peeks at the TLS ClientHello to
/// extract the SNI, and — if the policy dictates interception —
/// dynamically restructures the channel pipeline with:
///
/// 1. **NIOSSLServerHandler** — terminates the client's TLS session
///    using a dynamically‑minted certificate for the target host.
/// 2. **HTTPRequestDecoder** / **HTTPResponseEncoder** — deserialises
///    cleartext bytes into structured HTTP frames.
///
/// > Important: This handler removes itself from the pipeline once
/// > reconfiguration is complete.
/// NIO guarantees that a `ChannelInboundHandler` is only ever invoked
/// from a single `EventLoop` thread.  All mutable state is confined
/// to the event‑loop.
public final class MitMStreamChannelHandler: ChannelInboundHandler {
    public typealias InboundIn  = ByteBuffer
    public typealias InboundOut = ByteBuffer
    public typealias OutboundOut = Never

    // ── State ──────────────────────────────────────────────────────
    private var buffer: ByteBuffer
    private var postSNIBuffer: ByteBuffer
    private let certificateManager: MitMCertificateManager
    private let policy: MitMPolicy
    private var reconfigured = false

    // MARK: - Initialisation

    public init(certificateManager: MitMCertificateManager, policy: MitMPolicy) {
        self.certificateManager = certificateManager
        self.policy = policy
        self.buffer = ByteBuffer()
        self.postSNIBuffer = ByteBuffer()
    }

    // MARK: - ChannelInboundHandler Conformance

    public func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        var incoming = unwrapInboundIn(data)

        if reconfigured {
            postSNIBuffer.writeBuffer(&incoming)
            return
        }

        buffer.writeBuffer(&incoming)

        switch SNIParser.parse(&buffer) {
        case .sni(let host):
            reconfigured = true
            let ctx = context
            Task { await handleSNI(host: host, context: ctx) }

        case .needMoreData:
            break

        case .notApplicable:
            reconfigured = true
            let buffered = buffer
            buffer.clear()
            if buffered.readableBytes > 0 {
                context.fireChannelRead(wrapInboundOut(buffered))
            }
        }
    }

    // MARK: - Pipeline Reconfiguration

    private func handleSNI(host: String, context: ChannelHandlerContext) async {
        let action = await policy.shouldIntercept(host: host)

        switch action {
        case .bypass:
            let initialBytes = buffer
            let subsequentBytes = postSNIBuffer
            buffer.clear()
            postSNIBuffer.clear()

            context.eventLoop.execute {
                if initialBytes.readableBytes > 0 {
                    context.fireChannelRead(self.wrapInboundOut(initialBytes))
                }
                if subsequentBytes.readableBytes > 0 {
                    context.fireChannelRead(self.wrapInboundOut(subsequentBytes))
                }
            }

        case .intercept:
            do {
                try await installInterceptionPipeline(host: host, context: context)
            } catch {
                context.fireErrorCaught(error)
            }
        }
    }

    private func installInterceptionPipeline(
        host: String,
        context: ChannelHandlerContext
    ) async throws {

        // 1. Obtain forged certificate.
        let (privateKey, certificate) = try await certificateManager.impersonateSpec(for: host)

        // 2. Create NIOSSL wrappers.
        let certData = SecCertificateCopyData(certificate) as Data
        let sslCert = try NIOSSLCertificate(bytes: Array(certData), format: .der)

        guard let rawKeyData = SecKeyCopyExternalRepresentation(privateKey, nil) as Data? else {
            throw MitMCertificateError.keyExportFailed(status: errSecParam)
        }

        let pkcs8Data: Data = rawKeyData.count <= 64
            ? PKCS8Encoder.wrapECPrivateKey(rawScalar: rawKeyData)
            : PKCS8Encoder.wrapRSAPrivateKey(rawPKCS1: rawKeyData)

        let sslKey = try NIOSSLPrivateKey(bytes: Array(pkcs8Data), format: .der)

        // 3. Build TLS configuration.
        var tlsConfig = TLSConfiguration.makeServerConfiguration(
            certificateChain: [.certificate(sslCert)],
            privateKey: .privateKey(sslKey)
        )
        tlsConfig.certificateVerification = .none

        let sslContext = try NIOSSLContext(configuration: tlsConfig)
        let sslHandler = NIOSSLServerHandler(context: sslContext)

        let channel = context.channel

        // 4. Capture buffered bytes and remove this handler.
        let initialClientHello = buffer
        let subsequentBytes = postSNIBuffer
        buffer.clear()
        postSNIBuffer.clear()

        // Use syncOperations for Sendable-safe pipeline mutation.
        channel.pipeline.syncOperations.removeHandler(context: context)

        // 5. Add TLS server handler.
        try await channel.pipeline.addHandler(sslHandler, name: "sslServer")

        // 6. Add HTTP codecs.
        let httpDecoder = ByteToMessageHandler(
            HTTPRequestDecoder(leftOverBytesStrategy: .forwardBytes)
        )
        let httpEncoder = HTTPResponseEncoder()

        try await channel.pipeline.addHandler(httpDecoder, name: "httpDecoder")
        try await channel.pipeline.addHandler(httpEncoder, name: "httpEncoder")

        // 7. Replay buffered ClientHello so the TLS handshake proceeds.
        if initialClientHello.readableBytes > 0 {
            channel.pipeline.fireChannelRead(NIOAny(initialClientHello))
        }
        if subsequentBytes.readableBytes > 0 {
            channel.pipeline.fireChannelRead(NIOAny(subsequentBytes))
        }
    }
}

// MARK: - Sendable Conformance

/// NIO guarantees single‑event‑loop confinement for channel handlers.
/// All mutable state in `MitMStreamChannelHandler` is accessed
/// exclusively from the event‑loop thread.
extension MitMStreamChannelHandler: @unchecked Sendable {}

// MARK: - Default Policy Implementation

/// A simple MitM policy that intercepts all hosts matching a given set
/// of domain patterns (supports `*` wildcard and `?` single‑character).
public struct PatternMitMPolicy: MitMPolicy {
    private let patterns: [String]

    public init(patterns: [String]) {
        self.patterns = patterns
    }

    public func shouldIntercept(host: String) async -> MitMPipelineAction {
        for pattern in patterns where match(host: host, pattern: pattern) {
            return .intercept(host: host)
        }
        return .bypass
    }

    private func match(host: String, pattern: String) -> Bool {
        if pattern == "*" { return true }
        let h = Array(host), p = Array(pattern)
        var dp = [Bool](repeating: false, count: p.count + 1)
        dp[0] = true
        for j in 0..<p.count where p[j] == "*" { dp[j + 1] = dp[j] }
        for i in 0..<h.count {
            var next = [Bool](repeating: false, count: p.count + 1)
            for j in 0..<p.count {
                if p[j] == "*" { next[j + 1] = next[j] || dp[j + 1] }
                else if p[j] == "?" || p[j] == h[i] { next[j + 1] = dp[j] }
            }
            dp = next
        }
        return dp[p.count]
    }
}
