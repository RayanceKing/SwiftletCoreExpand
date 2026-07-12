//===----------------------------------------------------------------------===//
//
//  MitMCertificateManager.swift
//  SwiftletCoreExpand
//
//  Manages Root CA lifecycle and dynamic, on‑the‑fly host‑certificate
//  minting for TLS Man‑in‑the‑Middle (MitM) interception.  Uses ECDSA
//  P‑256 by default for minimal handshake overhead; RSA‑2048 available
//  as a fallback for legacy clients.
//
//===----------------------------------------------------------------------===//

import Foundation
@preconcurrency import Security

// MARK: - Certificate Generation Errors

/// Enumerates failure modes encountered during certificate generation.
public enum MitMCertificateError: Error, Sendable, Equatable {
    /// The Security framework could not create the requested key pair.
    case keyGenerationFailed(status: OSStatus)
    /// The ASN.1 DER serialisation produced a malformed structure.
    case asn1EncodingFailed(reason: String)
    /// Failed to sign the TBS certificate with the issuer's private key.
    case signingFailed(status: OSStatus)
    /// `SecCertificateCreateWithData` rejected the DER payload.
    case certificateCreationFailed
    /// The Root CA has not been initialised — call `initializeRootCA()` first.
    case rootCANotInitialized
    /// An external representation of the key could not be obtained.
    case keyExportFailed(status: OSStatus)
}

// MARK: - ASN.1 DER Primitive Builder

/// Minimal DER‑compliant ASN.1 encoder used exclusively for X.509
/// certificate construction.  All methods produce `Data` values.
private enum ASN1 {

    // ── Tag constants ──────────────────────────────────────────────
    private enum Tag: UInt8 {
        case boolean          = 0x01
        case integer          = 0x02
        case bitString        = 0x03
        case octetString      = 0x04
        case null             = 0x05
        case oid              = 0x06
        case utf8String       = 0x0C
        case printableString  = 0x13
        case ia5String        = 0x16
        case utcTime          = 0x17
        case sequence         = 0x30
        case set              = 0x31
    }

    // ── Length encoding (definite‑form) ────────────────────────────
    private static func encodeLength(_ len: Int) -> Data {
        if len < 0x80 { return Data([UInt8(len)]) }
        var bytes = [UInt8]()
        var remaining = len
        while remaining > 0 {
            bytes.insert(UInt8(remaining & 0xFF), at: 0)
            remaining >>= 8
        }
        return Data([0x80 | UInt8(bytes.count)]) + Data(bytes)
    }

    // ── TLV helpers ────────────────────────────────────────────────
    private static func tlv(_ tag: Tag, _ content: Data) -> Data {
        var d = Data([tag.rawValue])
        d.append(encodeLength(content.count))
        d.append(content)
        return d
    }

    /// SEQUENCE / SET from an array of already‑encoded children.
    private static func tlv(_ tag: Tag, _ children: [Data]) -> Data {
        tlv(tag, children.reduce(into: Data()) { $0.append($1) })
    }

    // ── Primitive types ────────────────────────────────────────────

    /// DER‑encoded INTEGER from raw big‑endian bytes (strips leading
    /// zeros and inserts a zero byte if the high bit is set).
    static func INTEGER(_ value: Data) -> Data {
        var bytes = value
        while bytes.count > 1, bytes.first == 0x00 { bytes.removeFirst() }
        if let first = bytes.first, (first & 0x80) != 0 {
            bytes.insert(0x00, at: 0)
        }
        return tlv(.integer, bytes)
    }

    /// DER‑encoded INTEGER from a `UInt64`.
    static func INTEGER(_ value: UInt64) -> Data {
        var v = value.bigEndian
        let d = withUnsafeBytes(of: &v) { Data($0) }
        let trimmed = d.drop { $0 == 0x00 }
        if trimmed.isEmpty { return tlv(.integer, Data([0x00])) }
        return INTEGER(Data(trimmed))
    }

    /// DER‑encoded BIT STRING (first byte = number of unused bits in
    /// the final octet; almost always `0x00` for certificate usage).
    static func BIT_STRING(_ bytes: Data, unusedBits: UInt8 = 0) -> Data {
        var content = Data([unusedBits])
        content.append(bytes)
        return tlv(.bitString, content)
    }

    static func OCTET_STRING(_ bytes: Data) -> Data {
        tlv(.octetString, bytes)
    }

    static func NULL() -> Data {
        tlv(.null, Data())
    }

    /// Encodes a dotted OID string (e.g. `"1.2.840.113549.1.1.11"`).
    static func OID(_ dotted: String) -> Data {
        let components = dotted.split(separator: ".").compactMap { UInt64($0) }
        guard components.count >= 2 else { return tlv(.oid, Data()) }
        var encoded = Data()
        encoded.append(UInt8(components[0] * 40 + components[1]))
        for c in components.dropFirst(2) {
            var stack = [UInt8]()
            var v = c
            repeat {
                stack.insert(UInt8(v & 0x7F) | (stack.isEmpty ? 0x00 : 0x80), at: 0)
                v >>= 7
            } while v > 0
            encoded.append(contentsOf: stack)
        }
        return tlv(.oid, encoded)
    }

    /// DER‑encoded UTCTime (YYMMDDHHmmssZ).
    static func UTCTime(_ date: Date) -> Data {
        let f = DateFormatter()
        f.timeZone = TimeZone(secondsFromGMT: 0)
        f.dateFormat = "yyMMddHHmmss'Z'"
        f.locale = Locale(identifier: "en_US_POSIX")
        return tlv(.utcTime, f.string(from: date).data(using: .ascii)!)
    }

    static func PRINTABLE_STRING(_ s: String) -> Data {
        tlv(.printableString, s.data(using: .ascii)!)
    }

    static func IA5_STRING(_ s: String) -> Data {
        tlv(.ia5String, s.data(using: .ascii)!)
    }

    static func BOOLEAN(_ value: Bool) -> Data {
        var d = Data([0x01, 0x01])
        d.append(value ? 0xFF : 0x00)
        return d
    }

    static func SEQUENCE(_ children: [Data]) -> Data {
        tlv(.sequence, children)
    }

    static func SET(_ children: [Data]) -> Data {
        tlv(.set, children)
    }

    /// Context‑tagged explicit wrapper: `[context] EXPLICIT <inner>`.
    static func CONTEXT_EXPLICIT(_ tag: UInt8, _ inner: Data) -> Data {
        var d = Data([0xA0 | tag])
        d.append(encodeLength(inner.count))
        d.append(inner)
        return d
    }
}

// MARK: - X.509 OID Catalogue

/// Well‑known Object Identifiers required for X.509 v3 certificate
/// construction.
private enum X509OID {
    // Signature algorithms
    static let ecdsaWithSHA256 = "1.2.840.10045.4.3.2"
    static let sha256WithRSA   = "1.2.840.113549.1.1.11"

    // Public‑key algorithms
    static let ecPublicKey     = "1.2.840.10045.2.1"
    static let rsaEncryption   = "1.2.840.113549.1.1.1"

    // Named curves
    static let secp256r1       = "1.2.840.10045.3.1.7"

    // Distinguished‑Name attributes
    static let commonName              = "2.5.4.3"
    static let organizationName        = "2.5.4.10"
    static let organizationalUnitName  = "2.5.4.11"
    static let countryName             = "2.5.4.6"
    static let stateOrProvinceName     = "2.5.4.8"

    // Extensions
    static let basicConstraints = "2.5.29.19"
    static let keyUsage         = "2.5.29.15"
    static let subjectAltName   = "2.5.29.17"
    static let extendedKeyUsage = "2.5.29.37"

    // Extended Key Usage values
    static let serverAuth = "1.3.6.1.5.5.7.3.1"
}

// MARK: - X.509 Certificate Builder

/// Assembles a DER‑encoded X.509 v3 certificate from its constituent
/// parts.  This is a focused, minimal implementation — it supports
/// only the fields that a MitM proxy needs.
private enum X509Builder {

    /// Distinguished‑Name components.
    struct NameComponents {
        var commonName:         String
        var organization:       String = "Swiftlet MitM"
        var organizationalUnit: String = "Proxy"
        var country:            String = "US"
        var state:              String = "California"
    }

    /// Build a fully DER‑encoded X.509 v3 certificate.
    static func build(
        subject: NameComponents,
        issuer: NameComponents,
        publicKey: Data,
        serialNumber: UInt64,
        notBefore: Date,
        notAfter: Date,
        extensions: Data,
        issuerPrivateKey: SecKey,
        signatureAlgorithmOID: String
    ) throws -> Data {

        // ── Algorithm Identifier ───────────────────────────────────
        // RSA requires a NULL parameter; ECDSA does not (RFC 5758).
        let sigAlgID: Data
        if signatureAlgorithmOID == X509OID.sha256WithRSA {
            sigAlgID = ASN1.SEQUENCE([
                ASN1.OID(signatureAlgorithmOID),
                ASN1.NULL(),
            ])
        } else {
            sigAlgID = ASN1.SEQUENCE([
                ASN1.OID(signatureAlgorithmOID),
            ])
        }

        // ── Distinguished Name encoder ─────────────────────────────
        func encodeName(_ c: NameComponents) -> Data {
            ASN1.SEQUENCE([
                ASN1.SET([ASN1.SEQUENCE([
                    ASN1.OID(X509OID.countryName),
                    ASN1.PRINTABLE_STRING(c.country),
                ])]),
                ASN1.SET([ASN1.SEQUENCE([
                    ASN1.OID(X509OID.stateOrProvinceName),
                    ASN1.PRINTABLE_STRING(c.state),
                ])]),
                ASN1.SET([ASN1.SEQUENCE([
                    ASN1.OID(X509OID.organizationName),
                    ASN1.PRINTABLE_STRING(c.organization),
                ])]),
                ASN1.SET([ASN1.SEQUENCE([
                    ASN1.OID(X509OID.organizationalUnitName),
                    ASN1.PRINTABLE_STRING(c.organizationalUnit),
                ])]),
                ASN1.SET([ASN1.SEQUENCE([
                    ASN1.OID(X509OID.commonName),
                    ASN1.PRINTABLE_STRING(c.commonName),
                ])]),
            ])
        }

        // ── TBSCertificate ─────────────────────────────────────────
        // Version is [0] EXPLICIT INTEGER — NOT wrapped in an
        // additional SEQUENCE.
        let version = ASN1.CONTEXT_EXPLICIT(0, ASN1.INTEGER(2))
        let tbs = ASN1.SEQUENCE([
            version,
            ASN1.INTEGER(serialNumber),
            sigAlgID,
            encodeName(issuer),
            ASN1.SEQUENCE([
                ASN1.UTCTime(notBefore),
                ASN1.UTCTime(notAfter),
            ]),
            encodeName(subject),
            publicKey,
            ASN1.CONTEXT_EXPLICIT(3, extensions),
        ])

        // ── Signature ──────────────────────────────────────────────
        let rawSignature: Data
        let isECDSA: Bool

        switch signatureAlgorithmOID {
        case X509OID.ecdsaWithSHA256:
            isECDSA = true
            var signingError: Unmanaged<CFError>?
            guard let sig = SecKeyCreateSignature(
                issuerPrivateKey,
                .ecdsaSignatureMessageX962SHA256,
                tbs as CFData,
                &signingError
            ) as Data? else {
                let code = signingError.map { CFErrorGetCode($0.takeRetainedValue()) } ?? -1
                throw MitMCertificateError.signingFailed(status: OSStatus(code))
            }
            rawSignature = sig

        case X509OID.sha256WithRSA:
            isECDSA = false
            var signingError: Unmanaged<CFError>?
            guard let sig = SecKeyCreateSignature(
                issuerPrivateKey,
                .rsaSignatureMessagePKCS1v15SHA256,
                tbs as CFData,
                &signingError
            ) as Data? else {
                let code = signingError.map { CFErrorGetCode($0.takeRetainedValue()) } ?? -1
                throw MitMCertificateError.signingFailed(status: OSStatus(code))
            }
            rawSignature = sig

        default:
            throw MitMCertificateError.asn1EncodingFailed(
                reason: "Unsupported signature algorithm: \(signatureAlgorithmOID)"
            )
        }

        // ── Encode signature value ─────────────────────────────────
        //
        // ECDSA: SecKeyCreateSignature returns raw r || s (e.g. 64
        // bytes for P‑256).  X.509 requires a DER‑encoded
        // ECDSA‑Sig‑Value: SEQUENCE { INTEGER r, INTEGER s }.
        //
        // RSA: the signature is already a single INTEGER value that
        // goes directly into the BIT STRING.
        let encodedSignature: Data
        if isECDSA {
            let coordSize = rawSignature.count / 2
            let r = rawSignature.prefix(coordSize)
            let s = rawSignature.suffix(coordSize)
            encodedSignature = ASN1.SEQUENCE([
                ASN1.INTEGER(Data(r)),
                ASN1.INTEGER(Data(s)),
            ])
        } else {
            encodedSignature = rawSignature
        }

        // ── Assemble final Certificate ─────────────────────────────
        return ASN1.SEQUENCE([
            tbs,
            sigAlgID,
            ASN1.BIT_STRING(encodedSignature),
        ])
    }
}

// MARK: - Key Algorithm Selection

/// Supported asymmetric key algorithms.
public enum MitMKeyAlgorithm: Sendable {
    /// ECDSA on the NIST P‑256 curve — compact, fast, recommended.
    case ecdsaP256
    /// RSA 2048‑bit — wider legacy client compatibility.
    case rsa2048
}

// MARK: - Cached Certificate Entry

/// Holds a generated key–certificate pair in the in‑memory cache.
///
/// Uses `@unchecked Sendable` because `SecKey` and `SecCertificate`
/// are thread‑safe C types that lack formal `Sendable` conformance
/// from the Security framework.  The enclosing `actor` provides
/// exclusive access, guaranteeing safety.
private struct CachedHostCert: @unchecked Sendable {
    let privateKey: SecKey
    let certificate: SecCertificate
}

// MARK: - MitM Certificate Manager Actor

/// Thread‑safe, memory‑isolated actor that owns the Root CA lifecycle
/// and caches dynamically‑minted host certificates.
///
/// ## Usage
/// ```swift
/// let manager = MitMCertificateManager()
/// try await manager.initializeRootCA(algorithm: .ecdsaP256)
/// let pem = await manager.rootCAPEMString()
/// // Install `pem` as a trusted root on the device.
/// let (key, cert) = try await manager.impersonateSpec(for: "example.com")
/// ```
public actor MitMCertificateManager {

    // ── Stored State ───────────────────────────────────────────────

    private var rootAlgorithm: MitMKeyAlgorithm = .ecdsaP256
    private var rootPrivateKey: SecKey?
    private var rootCertificate: SecCertificate?
    private var cachedRootPEM: String?
    private var hostCertificateCache: [String: CachedHostCert] = [:]

    // MARK: - Random Serial

    private func randomSerial() -> UInt64 {
        var serial: UInt64 = 0
        withUnsafeMutableBytes(of: &serial) { buf in
            _ = SecRandomCopyBytes(kSecRandomDefault, buf.count, buf.baseAddress!)
        }
        return serial
    }

    // MARK: - Key Generation

    private func generateKeyPair(algorithm: MitMKeyAlgorithm) throws -> SecKey {
        let attributes: [String: Any]
        switch algorithm {
        case .ecdsaP256:
            attributes = [
                kSecAttrKeyType as String:       kSecAttrKeyTypeECSECPrimeRandom,
                kSecAttrKeySizeInBits as String: 256,
                kSecAttrKeyClass as String:      kSecAttrKeyClassPrivate,
            ]
        case .rsa2048:
            attributes = [
                kSecAttrKeyType as String:       kSecAttrKeyTypeRSA,
                kSecAttrKeySizeInBits as String: 2048,
                kSecAttrKeyClass as String:      kSecAttrKeyClassPrivate,
            ]
        }

        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            let code = error.map { CFErrorGetCode($0.takeRetainedValue()) } ?? -1
            throw MitMCertificateError.keyGenerationFailed(status: OSStatus(code))
        }
        return key
    }

    // MARK: - SubjectPublicKeyInfo Encoding

    private func subjectPublicKeyInfo(for privateKey: SecKey) throws -> Data {
        guard let publicKey = SecKeyCopyPublicKey(privateKey) else {
            throw MitMCertificateError.keyExportFailed(status: errSecParam)
        }
        guard let externalRep = SecKeyCopyExternalRepresentation(publicKey, nil) as Data? else {
            throw MitMCertificateError.keyExportFailed(status: errSecParam)
        }

        switch rootAlgorithm {
        case .ecdsaP256:
            let algID = ASN1.SEQUENCE([
                ASN1.OID(X509OID.ecPublicKey),
                ASN1.OID(X509OID.secp256r1),
            ])
            return ASN1.SEQUENCE([
                algID,
                ASN1.BIT_STRING(externalRep),
            ])

        case .rsa2048:
            let algID = ASN1.SEQUENCE([
                ASN1.OID(X509OID.rsaEncryption),
                ASN1.NULL(),
            ])
            return ASN1.SEQUENCE([
                algID,
                ASN1.BIT_STRING(externalRep),
            ])
        }
    }

    private var signatureAlgorithmOID: String {
        switch rootAlgorithm {
        case .ecdsaP256: return X509OID.ecdsaWithSHA256
        case .rsa2048:   return X509OID.sha256WithRSA
        }
    }

    // MARK: - Extension Builders

    /// Build the v3 Extensions SEQUENCE for the self‑signed Root CA.
    private func buildRootCAExtensions() -> Data {
        // Basic Constraints: CA=true, critical
        let basicConstraints = ASN1.SEQUENCE([
            ASN1.OID(X509OID.basicConstraints),
            ASN1.BOOLEAN(true),
            ASN1.OCTET_STRING(ASN1.SEQUENCE([
                ASN1.INTEGER(1),     // isCA = true
            ])),
        ])

        // Key Usage: keyCertSign | cRLSign, critical
        // Bit positions: 5 (keyCertSign), 6 (cRLSign) → bits 5,6 set
        // The BIT STRING content is: 0x01 (keyCertSign at bit 5 in byte 0? no...)
        // keyUsage bits per RFC 5280 §4.2.1.3:
        //   0: digitalSignature
        //   1: nonRepudiation
        //   2: keyEncipherment
        //   3: dataEncipherment
        //   4: keyAgreement
        //   5: keyCertSign
        //   6: cRLSign
        //   7: encipherOnly
        //   8: decipherOnly
        // With unused bits = 0, byte 0 holds bits 7-0, byte 1 holds bits 15-8.
        // keyCertSign (5) + cRLSign (6) → byte 0: 0x60 (0110 0000)
        // Key Usage bits per RFC 5280 §4.2.1.3 (BIT STRING, MSB first):
        //   0 = digitalSignature  (0x80)
        //   1 = nonRepudiation    (0x40)
        //   2 = keyEncipherment   (0x20)
        //   3 = dataEncipherment  (0x10)
        //   4 = keyAgreement      (0x08)
        //   5 = keyCertSign       (0x04)
        //   6 = cRLSign           (0x02)
        // Root CA: keyCertSign(5) + cRLSign(6) = 0x06
        let keyUsage = ASN1.SEQUENCE([
            ASN1.OID(X509OID.keyUsage),
            ASN1.BOOLEAN(true),
            ASN1.OCTET_STRING(ASN1.BIT_STRING(Data([0x06]))),
        ])

        return ASN1.SEQUENCE([basicConstraints, keyUsage])
    }

    /// Build the v3 Extensions SEQUENCE for a leaf (host‑impersonation)
    /// certificate.  The Subject Alternative Name (SAN) is the critical
    /// field that suppresses hostname‑mismatch warnings.
    private func buildLeafExtensions(host: String) -> Data {
        // Basic Constraints: not a CA (default), critical
        let basicConstraints = ASN1.SEQUENCE([
            ASN1.OID(X509OID.basicConstraints),
            ASN1.BOOLEAN(true),
            ASN1.OCTET_STRING(ASN1.SEQUENCE([])),
        ])

        // Key Usage: digitalSignature, keyEncipherment
        // Bits 0 (digitalSignature), 2 (keyEncipherment) → byte 0: 0x05,
        // then set the high bit of the second byte to indicate these are
        // in the first 8 bits: actually: 1010 0000 for padded 8 bits.
        // Let's use 9 bits: digitalSignature=0, keyEncipherment=2.
        // Byte 0 (bits 7-0): bit 0 = 1, bit 2 = 1 → 0x05... wait:
        // Bits 7-0 map to: 7:0, 6:1, 5:2, 4:3, 3:4, 2:5, 1:6, 0:7
        // So bit position 0 → byte 0, msb (0x80)
        //    bit position 2 → byte 0, bit 5 (0x20)
        // → byte 0 = 0xA0
        let keyUsage = ASN1.SEQUENCE([
            ASN1.OID(X509OID.keyUsage),
            ASN1.BOOLEAN(true),
            ASN1.OCTET_STRING(ASN1.BIT_STRING(Data([0xA0]))),
        ])

        // Subject Alternative Name: DNS=host
        let sanInner = ASN1.SEQUENCE([
            ASN1.CONTEXT_EXPLICIT(2, ASN1.IA5_STRING(host)),
        ])
        let sanExtension = ASN1.SEQUENCE([
            ASN1.OID(X509OID.subjectAltName),
            ASN1.BOOLEAN(false),
            ASN1.OCTET_STRING(sanInner),
        ])

        // Extended Key Usage: serverAuth
        let ekuInner = ASN1.SEQUENCE([
            ASN1.OID(X509OID.serverAuth),
        ])
        let ekuExtension = ASN1.SEQUENCE([
            ASN1.OID(X509OID.extendedKeyUsage),
            ASN1.BOOLEAN(false),
            ASN1.OCTET_STRING(ekuInner),
        ])

        return ASN1.SEQUENCE([basicConstraints, keyUsage, sanExtension, ekuExtension])
    }

    // MARK: - Public API

    /// Initialise (or regenerate) the Root CA.
    ///
    /// If a Root CA already exists this method **overwrites** it and
    /// flushes the host‑certificate cache.
    ///
    /// - Parameter algorithm: Key algorithm for the Root CA
    ///   (default `.ecdsaP256`).
    public func initializeRootCA(algorithm: MitMKeyAlgorithm = .ecdsaP256) throws {
        rootAlgorithm = algorithm
        hostCertificateCache.removeAll()
        cachedRootPEM = nil

        // 1. Generate key pair.
        let key = try generateKeyPair(algorithm: algorithm)
        rootPrivateKey = key

        // 2. Encode SubjectPublicKeyInfo.
        let spki = try subjectPublicKeyInfo(for: key)

        // 3. Build extensions.
        let extensions = buildRootCAExtensions()

        // 4. Assemble self‑signed certificate.
        let now = Date()
        let notAfter = Calendar.current.date(byAdding: .year, value: 10, to: now)!
        let serial = randomSerial()

        let name = X509Builder.NameComponents(
            commonName: "Swiftlet MitM Root CA",
            organization: "SwiftletCoreExpand",
            organizationalUnit: "Man-in-the-Middle Proxy"
        )

        let certDER = try X509Builder.build(
            subject: name,
            issuer: name,
            publicKey: spki,
            serialNumber: serial,
            notBefore: now,
            notAfter: notAfter,
            extensions: extensions,
            issuerPrivateKey: key,
            signatureAlgorithmOID: signatureAlgorithmOID
        )

        // 5. Create SecCertificate from DER.
        guard let certificate = SecCertificateCreateWithData(nil, certDER as CFData) else {
            throw MitMCertificateError.certificateCreationFailed
        }
        rootCertificate = certificate

        // 6. Cache PEM representation.
        cachedRootPEM = pemString(from: certDER)
    }

    /// Returns the Root CA certificate as a PEM‑formatted string
    /// suitable for system trust‑store installation.
    public func rootCAPEMString() -> String? {
        return cachedRootPEM
    }

    /// Generates (or retrieves from cache) a forged leaf certificate
    /// impersonating `host`.
    ///
    /// The returned leaf certificate is signed by the Root CA and
    /// includes a Subject Alternative Name for `host`, ensuring that
    /// TLS clients will trust the connection without certificate
    /// warnings — **provided the Root CA is installed as a trusted
    /// anchor** on the device.
    ///
    /// - Parameter host: Fully‑qualified domain name
    ///   (e.g. `"api.example.com"`).
    /// - Returns: A tuple `(privateKey, leafCertificate)`.
    public func impersonateSpec(for host: String) throws -> (SecKey, SecCertificate) {
        // ── Cache hit ──────────────────────────────────────────────
        if let cached = hostCertificateCache[host] {
            return (cached.privateKey, cached.certificate)
        }

        // ── Precondition ───────────────────────────────────────────
        guard let issuerKey = rootPrivateKey else {
            throw MitMCertificateError.rootCANotInitialized
        }

        // 1. Generate host key pair.
        let hostKey = try generateKeyPair(algorithm: rootAlgorithm)

        // 2. Encode SubjectPublicKeyInfo.
        let spki = try subjectPublicKeyInfo(for: hostKey)

        // 3. Build leaf extensions (includes SAN for `host`).
        let extensions = buildLeafExtensions(host: host)

        // 4. Assemble leaf certificate.
        let now = Date()
        let notAfter = Calendar.current.date(byAdding: .year, value: 1, to: now)!
        let serial = randomSerial()

        let issuerName = X509Builder.NameComponents(
            commonName: "Swiftlet MitM Root CA",
            organization: "SwiftletCoreExpand",
            organizationalUnit: "Man-in-the-Middle Proxy"
        )
        let subjectName = X509Builder.NameComponents(
            commonName: host,
            organization: "Swiftlet MitM",
            organizationalUnit: "Dynamic Host Certificate"
        )

        let certDER = try X509Builder.build(
            subject: subjectName,
            issuer: issuerName,
            publicKey: spki,
            serialNumber: serial,
            notBefore: now,
            notAfter: notAfter,
            extensions: extensions,
            issuerPrivateKey: issuerKey,
            signatureAlgorithmOID: signatureAlgorithmOID
        )

        // 5. Create SecCertificate from DER.
        guard let certificate = SecCertificateCreateWithData(nil, certDER as CFData) else {
            throw MitMCertificateError.certificateCreationFailed
        }

        // 6. Populate cache.
        let entry = CachedHostCert(privateKey: hostKey, certificate: certificate)
        hostCertificateCache[host] = entry

        // 7. Lazy eviction: if cache exceeds 512 entries, drop a
        //    random entry to bound memory usage.
        if hostCertificateCache.count > 512 {
            if let randomKey = hostCertificateCache.keys.first {
                hostCertificateCache.removeValue(forKey: randomKey)
            }
        }

        return (hostKey, certificate)
    }

    /// Explicitly evicts a cached host certificate.
    public func evictHost(_ host: String) {
        hostCertificateCache.removeValue(forKey: host)
    }

    /// Removes all cached host certificates.
    public func evictAllHosts() {
        hostCertificateCache.removeAll()
    }

    /// Returns the number of cached host certificates.
    public var cachedHostCount: Int {
        hostCertificateCache.count
    }

    // MARK: - PEM Helpers

    private func pemString(from der: Data) -> String {
        let base64 = der.base64EncodedString(options: .lineLength64Characters)
        return "-----BEGIN CERTIFICATE-----\n\(base64)\n-----END CERTIFICATE-----"
    }
}
