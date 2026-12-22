/*
 * Copyright (c) 2014-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of WWCP POI TS <https://github.com/OpenChargingCloud/WWCP_POI.TS>
 *
 * Licensed under the Affero GPL license, Version 3.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.gnu.org/licenses/agpl.html
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import { currentBudget, materialCache } from '../verificationBudget.ts';
import { traced, type VerificationTrace } from '../verificationTrace.ts';
import {
    CoseAlgorithms,
    CoseCurves,
    CoseKey,
    DerReader,
    KEY_TYPE_AKP,
    KEY_TYPE_EC2,
    KEY_TYPE_OKP,
    Tag,
    X509Name,
    derTime,
    type CoseAlgorithm,
    type CoseCurve,
} from '@vanaheimr/cose';

import { requireString } from '../common.ts';
import { CONTEXT, TAG, integerOf, isInteger, isNull, isOID, isSequence, oidOf, readBER, type BER } from '../crypto/ber.ts';
import { certificateOf, issuedBy, type Certificate } from '../crypto/certificates.ts';
import { PRIME_CURVES, type PrimeCurve } from '../crypto/curves.ts';
import { decodePoint } from '../crypto/ecc.ts';
import { hash } from '../crypto/hash.ts';
import { compositePublicKeyOf, publicKeyOf, subjectPublicKeyInfo } from '../crypto/publicKeys.ts';
import { bytesEqual, fromBase64, toBase64, toHex } from '../encoding/text.ts';
import { measurementKeyReasons, POIError, required } from '../errors.ts';
import { etagToText } from '../etags.ts';
import { get, isArray, isObject, type JSONObject, type JSONValue } from '../json/value.ts';
import { TrustContext } from '../proofs/trustContext.ts';
import type { ChargingStationProof, VerifiedProof } from '../proofs/stationProof.ts';
import { verifyStationWithProof, type VerifiedChargingStation } from './chargingStation.ts';

export type MeasurementKeyFormat = 'spki-der' | 'cose-key';
export type MeasurementKeySource = 'evse-meter' | 'station-meter' | 'charging-station';
export type MeasurementCertificateTrust = 'none' | 'chain-verified' | 'ca-anchored';
export type MeasurementKeyProblem = keyof typeof measurementKeyReasons;

/**
 * A measurement key refused: `code` is its problem in lower case, as WWCP_POI3 (`MeasurementKeyProblem`) and the conformance
 * vectors name it, e.g. `invalid-key`; `reasonCode` the upper-case code every POIError has, e.g. `METER_KEY_INVALID`.
 */
export class MeasurementKeyError extends POIError {
    public constructor(
        public override readonly code: MeasurementKeyProblem,
        message: string,
    ) {
        super(message, { code: measurementKeyReasons[code] });
    }
}

export interface ParseMeasurementPublicKeyOptions {
    /** Evaluation timestamp (ms since Unix epoch) at which X.509 certificate validity windows must hold. */
    readonly at?: number;
    /** Caller-pinned trusted root/CA certificates (canonical Base64 of strict DER X.509 certificates). */
    readonly trustedCertificates?: readonly string[];
    /** Opt in to section 14.1 empty-set semantics. An explicit [] otherwise fails closed. */
    readonly allowEmptyTrustedCertificates?: boolean;
    /** Require a verified X.509 certificateChain even when no external trustedCertificates are supplied. */
    readonly requireCertificateChain?: boolean;
    /**
     * The algorithms of the keys that may sign a certificate of the certificateChain, named as measurement keys are, `RSA`
     * for RSA keys: `DEFAULT_ACCEPTED_CERTIFICATE_ALGORITHMS` unless given (14.1).
     */
    readonly acceptedCertificateAlgorithms?: readonly string[];
}

/** The most certificates a certificateChain may hold (SPECIFICATION.md 14.1). */
export const MAX_CERTIFICATE_CHAIN_LENGTH = 4;

/** The smallest modulus, in bits, of an RSA key signing a certificate of a certificateChain (SPECIFICATION.md 14.1). */
export const MIN_RSA_MODULUS_BITS = 2048;

/** The algorithm of an RSA key signing a certificate, as named in the accepted certificate algorithms. */
const RSA = 'RSA';

/**
 * The algorithms of the keys that may sign a certificate of a certificateChain, unless the verifier names others
 * (SPECIFICATION.md 14.1): no metrology curves, no secp256k1 and no brainpool curves other than P256r1, P384r1 and P512r1
 * for CA keys; RSA keys of at least `MIN_RSA_MODULUS_BITS` bits.
 */
export const DEFAULT_ACCEPTED_CERTIFICATE_ALGORITHMS: readonly string[] = Object.freeze([
    'ECDSA-secp256r1',
    'ECDSA-secp384r1',
    'ECDSA-secp521r1',
    'ECDSA-brainpoolP256r1',
    'ECDSA-brainpoolP384r1',
    'ECDSA-brainpoolP512r1',
    'EdDSA-Ed25519',
    'EdDSA-Ed448',
    'ML-DSA-44',
    'ML-DSA-65',
    'ML-DSA-87',
    RSA,
]);

/**
 * The extensions a verifier evaluates or may ignore safely, and so the only ones a certificate may mark critical:
 * basicConstraints, keyUsage, extendedKeyUsage, subjectAltName, subjectKeyIdentifier, authorityKeyIdentifier.
 */
const UNDERSTOOD_CRITICAL_EXTENSIONS: ReadonlySet<string> = new Set([
    '2.5.29.19',
    '2.5.29.15',
    '2.5.29.37',
    '2.5.29.17',
    '2.5.29.14',
    '2.5.29.35',
]);

const EXTENDED_KEY_USAGE = '2.5.29.37';
const ANY_EXTENDED_KEY_USAGE = '2.5.29.37.0';

/** SHA-256, SHA-384, SHA-512. */
const SHA2_HASHES: ReadonlySet<string> = new Set(['2.16.840.1.101.3.4.2.1', '2.16.840.1.101.3.4.2.2', '2.16.840.1.101.3.4.2.3']);

/** The certificate signature algorithms of SHA-256, SHA-384 or SHA-512 (or none, for EdDSA and ML-DSA), but RSASSA-PSS, whose parameters say its hash. */
const PERMITTED_CERTIFICATE_SIGNATURES: ReadonlySet<string> = new Set([
    '1.2.840.10045.4.3.2',
    '1.2.840.10045.4.3.3',
    '1.2.840.10045.4.3.4', // ecdsa-with-SHA256/384/512
    '1.2.840.113549.1.1.11',
    '1.2.840.113549.1.1.12',
    '1.2.840.113549.1.1.13', // sha256/384/512WithRSAEncryption
    '1.3.101.112',
    '1.3.101.113', // Ed25519, Ed448
    '2.16.840.1.101.3.4.3.17',
    '2.16.840.1.101.3.4.3.18',
    '2.16.840.1.101.3.4.3.19', // ML-DSA-44/65/87
]);

const RSASSA_PSS = '1.2.840.113549.1.1.10';
const RSA_ENCRYPTION = '1.2.840.113549.1.1.1';
const MGF1 = '1.2.840.113549.1.1.8';

/**
 * A verified and normalized measurement public key (SPECIFICATION.md section 14.1).
 * The declared format is required; a 64-character hex @id never determines its derivation scheme.
 */
export interface MeasurementPublicKey {
    readonly id: string;
    readonly idScheme: 'sha256-spki' | 'sha256-cose-key-thumbprint';
    readonly canonicalId: string;
    readonly sourceFormat: MeasurementKeyFormat;
    readonly value: string;
    readonly encodings: readonly string[];
    readonly algorithm: string;
    readonly certificateChain: readonly string[];
    readonly certificateThumbprints: readonly string[];
    readonly certificateNotBefore?: number;
    readonly certificateNotAfter?: number;
}

export interface VerifyMeterKeyRequest {
    readonly evseId: string;
    readonly meterSerialNumber: string;
    readonly meterId?: string;
    readonly keyId?: string;
    /** Optional exact meter profile pin, independent of the POI signature policy and signatureMethod. */
    readonly keyAlgorithm?: string;
    readonly keyFormat: MeasurementKeyFormat;
    readonly meterSource?: MeasurementKeySource;
    readonly signatureMethod?: string;
    readonly trustedCertificates?: readonly string[];
    /** Interpret [] like omitted pins. Non-empty pins and requireCertificateChain still apply. */
    readonly allowEmptyTrustedCertificates?: boolean;
    readonly requireCertificateChain?: boolean;
    /** The algorithms of the keys that may sign a certificate of the certificateChain (`ParseMeasurementPublicKeyOptions`). */
    readonly acceptedCertificateAlgorithms?: readonly string[];
}

export interface VerifiedMeterKeyBinding {
    readonly evseId: string;
    readonly chargingStationId: string;
    readonly meterSource: MeasurementKeySource;
    readonly meterId: string;
    readonly meterSerialNumber: string;
    readonly signatureMethods: readonly string[];
    readonly signatureMethod?: string;
    readonly certificateTrust: MeasurementCertificateTrust;
    readonly key: MeasurementPublicKey;
    readonly evidence: {
        readonly roamingNetworkId: string;
        readonly roamingNetworkOperatorId: string;
        readonly commitId: string;
        readonly revision: number;
        readonly treeRoot: string;
        readonly keyStatementDigest: string;
        readonly verifiedAt: number;
        readonly validUntil: number;
        /** A current authenticated snapshot is not historical installation/key-rotation evidence. */
        readonly association: 'current-snapshot';
    };
}

// ---- Supported curve, algorithm and signature-method registries --------------------------------------------------

interface SupportedECSpec {
    readonly oid: string;
    readonly curveName: string;
    readonly algorithm: string;
    readonly primeCurve: PrimeCurve;
    readonly fieldSize: number;
    readonly coseCurve: CoseCurve | null;
}

function makeECSpec(oid: string, curveName: string, coseCurve: CoseCurve | null): SupportedECSpec {
    const primeCurve = required(PRIME_CURVES.get(oid), `Missing prime curve definition for ${curveName} (${oid})`);
    return {
        oid,
        curveName,
        algorithm: `ECDSA-${curveName}`,
        primeCurve,
        fieldSize: Math.ceil(primeCurve.bits / 8),
        coseCurve,
    };
}

const SUPPORTED_EC_SPECS: readonly SupportedECSpec[] = [
    // COSE EC2 prime curves (RFC 9053, RFC 8812, RFC 9864)
    makeECSpec('1.2.840.10045.3.1.7', 'secp256r1', CoseCurves.P256),
    makeECSpec('1.3.132.0.34', 'secp384r1', CoseCurves.P384),
    makeECSpec('1.3.132.0.35', 'secp521r1', CoseCurves.P521),
    makeECSpec('1.3.132.0.10', 'secp256k1', CoseCurves.secp256k1),
    makeECSpec('1.3.36.3.3.2.8.1.1.7', 'brainpoolP256r1', CoseCurves.brainpoolP256r1),
    makeECSpec('1.3.36.3.3.2.8.1.1.9', 'brainpoolP320r1', CoseCurves.brainpoolP320r1),
    makeECSpec('1.3.36.3.3.2.8.1.1.11', 'brainpoolP384r1', CoseCurves.brainpoolP384r1),
    makeECSpec('1.3.36.3.3.2.8.1.1.13', 'brainpoolP512r1', CoseCurves.brainpoolP512r1),

    // Non-COSE metrology EC prime curves (SPKI-DER only)
    makeECSpec('1.2.840.10045.3.1.1', 'secp192r1', null),
    makeECSpec('1.3.132.0.31', 'secp192k1', null),
    makeECSpec('1.3.132.0.33', 'secp224r1', null),
    makeECSpec('1.3.132.0.32', 'secp224k1', null),
    makeECSpec('1.3.36.3.3.2.8.1.1.8', 'brainpoolP256t1', null),
    makeECSpec('1.3.36.3.3.2.8.1.1.10', 'brainpoolP320t1', null),
    makeECSpec('1.3.36.3.3.2.8.1.1.12', 'brainpoolP384t1', null),
    makeECSpec('1.3.36.3.3.2.8.1.1.14', 'brainpoolP512t1', null),
];

const EC_BY_OID: ReadonlyMap<string, SupportedECSpec> = new Map(SUPPORTED_EC_SPECS.map(spec => [spec.oid, spec]));
const EC_BY_COSE_ID: ReadonlyMap<number, SupportedECSpec> = new Map(
    SUPPORTED_EC_SPECS.filter(spec => spec.coseCurve !== null).map(spec => [required(spec.coseCurve, 'COSE curve').id, spec]),
);

interface SupportedMLDSASpec {
    readonly oid: string;
    readonly name: 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87';
    readonly coseAlgorithm: CoseAlgorithm;
    readonly publicKeyBytes: number;
}

const SUPPORTED_MLDSA_SPECS: readonly SupportedMLDSASpec[] = [
    { oid: '2.16.840.1.101.3.4.3.17', name: 'ML-DSA-44', coseAlgorithm: CoseAlgorithms.MLDSA44, publicKeyBytes: 1312 },
    { oid: '2.16.840.1.101.3.4.3.18', name: 'ML-DSA-65', coseAlgorithm: CoseAlgorithms.MLDSA65, publicKeyBytes: 1952 },
    { oid: '2.16.840.1.101.3.4.3.19', name: 'ML-DSA-87', coseAlgorithm: CoseAlgorithms.MLDSA87, publicKeyBytes: 2592 },
];

const MLDSA_BY_OID: ReadonlyMap<string, SupportedMLDSASpec> = new Map(SUPPORTED_MLDSA_SPECS.map(spec => [spec.oid, spec]));
const MLDSA_BY_COSE_ID: ReadonlyMap<number, SupportedMLDSASpec> = new Map(
    SUPPORTED_MLDSA_SPECS.map(spec => [spec.coseAlgorithm.id, spec]),
);

const PREDEFINED_SIGNATURE_METHODS: readonly string[] = [
    'OCMF',
    'EDL40',
    'AlfenCrypt01',
    'AlfenCrypt03',
    'ChargePointCrypt01',
    'EMHCrypt01',
    'MennekesCrypt01',
    'PCDF',
];

const COSE_ENCODINGS: readonly string[] = Object.freeze(['COSE_Key', 'CBOR', 'base64']);
const SPKI_ENCODINGS: readonly string[] = Object.freeze(['SubjectPublicKeyInfo', 'DER', 'base64']);

/** DER OBJECT IDENTIFIER 1.2.840.10045.2.1 (`id-ecPublicKey`). */
const ID_EC_PUBLIC_KEY_DER = Uint8Array.of(0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01);
/** DER AlgorithmIdentifier prefix for Ed25519 SPKI (`30 2a 30 05 06 03 2b 65 70 03 21 00`). */
const ED25519_SPKI_PREFIX = Uint8Array.of(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00);
/** DER AlgorithmIdentifier prefix for Ed448 SPKI (`30 43 30 05 06 03 2b 65 71 03 3a 00`). */
const ED448_SPKI_PREFIX = Uint8Array.of(0x30, 0x43, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x71, 0x03, 0x3a, 0x00);

// ---- Internal DER, EC and X.509 helpers --------------------------------------------------------------------------

function concatBytes(...parts: readonly Uint8Array[]): Uint8Array {
    const total = parts.reduce((sum, part) => sum + part.length, 0);
    const out = new Uint8Array(total);
    let offset = 0;
    for (const part of parts) {
        out.set(part, offset);
        offset += part.length;
    }
    return out;
}

function derTLV(tag: number, content: Uint8Array): Uint8Array {
    if (content.length < 0x80) return concatBytes(Uint8Array.of(tag, content.length), content);
    if (content.length < 0x100) return concatBytes(Uint8Array.of(tag, 0x81, content.length), content);
    return concatBytes(Uint8Array.of(tag, 0x82, (content.length >> 8) & 0xff, content.length & 0xff), content);
}

function fixedWidthBytes(value: bigint, width: number): Uint8Array {
    const hex = value.toString(16).padStart(width * 2, '0');
    const out = new Uint8Array(width);
    for (let i = 0; i < width; i++) out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    return out;
}

function decodeECPoint(spec: SupportedECSpec, encoded: Uint8Array): { readonly x: Uint8Array; readonly y: Uint8Array } | null {
    const prefix = encoded[0];
    if (prefix === undefined) return null;
    // RFC 5480 section 2.2: uncompressed (0x04) or compressed (0x02/0x03); hybrid (0x06/0x07) and infinity (0x00) refused.
    const validLength =
        prefix === 0x04
            ? encoded.length === 1 + 2 * spec.fieldSize
            : (prefix === 0x02 || prefix === 0x03) && encoded.length === 1 + spec.fieldSize;
    if (!validLength) return null;
    try {
        const point = decodePoint(spec.primeCurve, encoded);
        if (point === undefined) return null;
        return {
            x: fixedWidthBytes(point.x, spec.fieldSize),
            y: fixedWidthBytes(point.y, spec.fieldSize),
        };
    } catch {
        return null;
    }
}

function isValidEdwardsRawKey(curve: 'Ed25519' | 'Ed448', rawBytes: Uint8Array): boolean {
    const expectedLength = curve === 'Ed25519' ? 32 : 57;
    if (rawBytes.length !== expectedLength) return false;
    try {
        const spki = concatBytes(curve === 'Ed25519' ? ED25519_SPKI_PREFIX : ED448_SPKI_PREFIX, rawBytes);
        publicKeyOf(subjectPublicKeyInfo(spki));
        return true;
    } catch {
        return false;
    }
}

function decodeCanonicalBase64(text: string, problem: MeasurementKeyProblem, what: string): Uint8Array {
    if (text.length === 0) throw new MeasurementKeyError(problem, `${what} must be canonical Base64!`);
    try {
        const decoded = fromBase64(text);
        if (decoded.length === 0) throw new MeasurementKeyError(problem, `${what} must be canonical Base64!`);
        return decoded;
    } catch (error) {
        if (error instanceof MeasurementKeyError) throw error;
        throw new MeasurementKeyError(problem, `${what} must be canonical Base64!`);
    }
}

interface ParsedSPKIMaterial {
    readonly canonicalId: string;
    readonly value: string;
    readonly encodings: readonly string[];
    readonly algorithm: string;
}

const cachedSPKI = materialCache<ParsedSPKIMaterial>();

function parseSPKIMaterial(bytes: Uint8Array): ParsedSPKIMaterial {
    if (currentBudget() === undefined || bytes.length > 12_288) return decodeSPKIMaterial(bytes);
    return cachedSPKI(toBase64(bytes), () => decodeSPKIMaterial(bytes));
}

function decodeSPKIMaterial(bytes: Uint8Array): ParsedSPKIMaterial {
    let spki: ReturnType<typeof subjectPublicKeyInfo>;
    try {
        spki = subjectPublicKeyInfo(bytes);
    } catch (error) {
        throw new MeasurementKeyError(
            'invalid-key',
            error instanceof Error ? error.message : 'Invalid measurement SubjectPublicKeyInfo',
        );
    }

    if (!spki.record.der)
        throw new MeasurementKeyError(
            'invalid-key',
            'A measurement SubjectPublicKeyInfo must be DER encoded, and nothing after it!',
        );

    const pad = spki.key.content[0];
    if (pad !== 0)
        throw new MeasurementKeyError(
            'invalid-key',
            'A measurement SubjectPublicKeyInfo bit string must have zero unused pad bits!',
        );

    const composite = compositePublicKeyOf(spki);
    if (composite !== undefined) {
        return {
            canonicalId: toHex(hash('sha256', bytes)),
            value: toBase64(bytes),
            encodings: SPKI_ENCODINGS,
            algorithm: composite.algorithm,
        };
    }

    const keyOctets = Uint8Array.from(spki.key.content.subarray(1));

    // 1. Elliptic curve public keys (COSE EC2 + non-COSE metrology prime curves)
    if (spki.algorithm === '1.2.840.10045.2.1') {
        if (spki.parameters === undefined || isNull(spki.parameters))
            throw new MeasurementKeyError(
                'invalid-key',
                'An EC measurement SubjectPublicKeyInfo must name an elliptic curve OID!',
            );
        if (!isOID(spki.parameters))
            throw new MeasurementKeyError(
                'unsupported-key',
                'Explicit EC curve parameters are not supported for measurement keys',
            );
        const curveOid = oidOf(spki.parameters);
        const spec = EC_BY_OID.get(curveOid);
        if (spec === undefined)
            throw new MeasurementKeyError('unsupported-key', `Unsupported EC measurement curve '${curveOid}'!`);

        const coords = decodeECPoint(spec, keyOctets);
        if (coords === null)
            throw new MeasurementKeyError(
                'invalid-key',
                `A measurement key needs a valid uncompressed or compressed ${spec.curveName} point!`,
            );

        if (spec.coseCurve !== null) {
            const cose = CoseKey.fromCoordinates(spec.coseCurve, coords.x, coords.y);
            return {
                canonicalId: toHex(cose.thumbprint()),
                value: toBase64(cose.toBytes()),
                encodings: COSE_ENCODINGS,
                algorithm: spec.algorithm,
            };
        }

        const algSeq = derTLV(0x30, concatBytes(ID_EC_PUBLIC_KEY_DER, spki.parameters.encoded));
        const bitStr = derTLV(0x03, concatBytes(Uint8Array.of(0x00, 0x04), coords.x, coords.y));
        const canonicalSPKI = derTLV(0x30, concatBytes(algSeq, bitStr));
        return {
            canonicalId: toHex(hash('sha256', canonicalSPKI)),
            value: toBase64(canonicalSPKI),
            encodings: SPKI_ENCODINGS,
            algorithm: spec.algorithm,
        };
    }

    // 2. Edwards curves (Ed25519, Ed448)
    if (spki.algorithm === '1.3.101.112' || spki.algorithm === '1.3.101.113') {
        if (spki.parameters !== undefined)
            throw new MeasurementKeyError(
                'invalid-key',
                'An EdDSA SubjectPublicKeyInfo must omit algorithm parameters [RFC 8410]!',
            );
        const isEd25519 = spki.algorithm === '1.3.101.112';
        const curveName = isEd25519 ? 'Ed25519' : 'Ed448';
        if (!isValidEdwardsRawKey(curveName, keyOctets))
            throw new MeasurementKeyError('invalid-key', `Invalid ${curveName} measurement public key!`);
        const cose = CoseKey.fromOkpPublicKey(isEd25519 ? CoseCurves.Ed25519 : CoseCurves.Ed448, keyOctets);
        return {
            canonicalId: toHex(cose.thumbprint()),
            value: toBase64(cose.toBytes()),
            encodings: COSE_ENCODINGS,
            algorithm: isEd25519 ? 'EdDSA-Ed25519' : 'EdDSA-Ed448',
        };
    }

    // 3. Post-quantum ML-DSA (ML-DSA-44, ML-DSA-65, ML-DSA-87)
    const mldsa = MLDSA_BY_OID.get(spki.algorithm);
    if (mldsa !== undefined) {
        if (spki.parameters !== undefined)
            throw new MeasurementKeyError(
                'invalid-key',
                'An ML-DSA SubjectPublicKeyInfo must omit algorithm parameters [RFC 9881]!',
            );
        if (keyOctets.length !== mldsa.publicKeyBytes)
            throw new MeasurementKeyError(
                'invalid-key',
                `Invalid ${mldsa.name} measurement public key length (${String(keyOctets.length)} != ${String(mldsa.publicKeyBytes)})!`,
            );
        const cose = CoseKey.fromAkpPublicKey(mldsa.coseAlgorithm, keyOctets);
        return {
            canonicalId: toHex(cose.thumbprint()),
            value: toBase64(cose.toBytes()),
            encodings: COSE_ENCODINGS,
            algorithm: mldsa.name,
        };
    }

    throw new MeasurementKeyError('unsupported-key', `Unsupported measurement public key algorithm '${spki.algorithm}'!`);
}

interface InspectedX509Certificate {
    readonly raw: Uint8Array;
    readonly base64: string;
    readonly thumbprint: string;
    readonly certificate: Certificate;
    readonly issuer: X509Name;
    readonly subject: X509Name;
    readonly notBefore: number;
    readonly notAfter: number;
    readonly isCA: boolean;
    /** As `GetBasicConstraints` gives it: -1 for no CA, its pathLenConstraint, or 2147483647 where a CA names none. */
    readonly basicConstraints: number;
    readonly keyUsage: readonly boolean[] | null;
    readonly extendedKeyUsage: readonly string[] | null;
    /** The X.509 version, 1 to 3. */
    readonly version: number;
}

/** How a certificate that is no X.509 certificate is refused, in the words of WWCP_POI3. */
interface CertificateRefusals {
    readonly invalid: (message: string) => string;
    readonly notDER: string;
}

const cachedCertificate = materialCache<InspectedX509Certificate>();

function inspectX509Certificate(
    raw: Uint8Array,
    base64: string,
    problem: MeasurementKeyProblem,
    label: string,
    refusals: CertificateRefusals,
): InspectedX509Certificate {
    return cachedCertificate(base64, () => decodeCertificate(raw, base64, problem, label, refusals));
}

function decodeCertificate(
    raw: Uint8Array,
    base64: string,
    problem: MeasurementKeyProblem,
    label: string,
    refusals: CertificateRefusals,
): InspectedX509Certificate {
    let parsed: ReturnType<typeof certificateOf>;
    try {
        parsed = certificateOf(raw);
    } catch (error) {
        throw new MeasurementKeyError(problem, refusals.invalid(error instanceof Error ? error.message : String(error)));
    }

    if (parsed?.der !== true) throw new MeasurementKeyError(problem, refusals.notDER);

    const { certificate } = parsed;
    const firstField = certificate.tbs.children[0];
    const hasExplicitVersion = firstField?.tagClass === CONTEXT && firstField.tagNumber === 0;
    const fields = hasExplicitVersion ? certificate.tbs.children.slice(1) : certificate.tbs.children;
    const [_serial, _tbsAlg, issuerRecord, validityRecord, subjectRecord, _spkiRecord, ...extras] = fields;

    if (issuerRecord === undefined || validityRecord === undefined || subjectRecord === undefined)
        throw new MeasurementKeyError(problem, `${label} has an incomplete TBSCertificate`);

    const [notBeforeRecord, notAfterRecord] = validityRecord.children;
    if (notBeforeRecord === undefined || notAfterRecord === undefined)
        throw new MeasurementKeyError(problem, `${label} has an incomplete validity sequence`);

    let issuer: X509Name;
    let subject: X509Name;
    let notBefore: number;
    let notAfter: number;

    try {
        issuer = X509Name.parse(new DerReader(issuerRecord.encoded, 'issuer').read(Tag.sequence), 'issuer');
        subject = X509Name.parse(new DerReader(subjectRecord.encoded, 'subject').read(Tag.sequence), 'subject');
        notBefore = derTime(new DerReader(notBeforeRecord.encoded, 'notBefore').read(), 'notBefore').getTime();
        notAfter = derTime(new DerReader(notAfterRecord.encoded, 'notAfter').read(), 'notAfter').getTime();
    } catch (error) {
        throw new MeasurementKeyError(
            problem,
            `${label} has invalid X.509 name or time fields: ${error instanceof Error ? error.message : String(error)}`,
        );
    }

    let isCA = false;
    let basicConstraints = -1;
    let keyUsage: readonly boolean[] | null = null;
    let extendedKeyUsage: readonly string[] | null = null;

    for (const extra of extras) {
        if (extra.tagClass === CONTEXT && extra.tagNumber === 3) {
            const list = extra.children[0];
            if (list !== undefined) {
                for (const extension of list.children) {
                    const oidRec = extension.children[0];
                    const valRec = extension.children.at(-1);
                    if (oidRec === undefined || valRec === undefined) continue;
                    const oid = oidOf(oidRec);
                    if (oid === '2.5.29.19') {
                        const invalidBC = `${label} has an invalid basicConstraints extension!`;
                        let bc: BER;
                        try {
                            bc = readBER(valRec.content);
                        } catch {
                            throw new MeasurementKeyError(problem, invalidBC);
                        }
                        if (!bc.der || !isSequence(bc) || bc.children.length > 2)
                            throw new MeasurementKeyError(problem, invalidBC);

                        let index = 0;
                        const first = bc.children[0];
                        if (first?.tagClass === 0 && first.tagNumber === TAG.boolean) {
                            // In DER, DEFAULT FALSE must be omitted; only TRUE (0xff) may be encoded explicitly.
                            if (first.content.length !== 1 || first.content[0] !== 0xff)
                                throw new MeasurementKeyError(problem, invalidBC);
                            isCA = true;
                            index = 1;
                        }

                        if (index < bc.children.length) {
                            const pathLen = bc.children[index];
                            if (index !== bc.children.length - 1 || !isCA || pathLen === undefined || !isInteger(pathLen))
                                throw new MeasurementKeyError(problem, invalidBC);
                            let parsedLen: bigint;
                            try {
                                parsedLen = integerOf(pathLen);
                            } catch {
                                throw new MeasurementKeyError(problem, invalidBC);
                            }
                            if (parsedLen < 0n || parsedLen > 2147483647n) throw new MeasurementKeyError(problem, invalidBC);
                            basicConstraints = Number(parsedLen);
                        } else if (isCA) {
                            basicConstraints = 2147483647;
                        }
                    } else if (oid === EXTENDED_KEY_USAGE) {
                        try {
                            extendedKeyUsage = readBER(valRec.content).children.map(usage => oidOf(usage));
                        } catch {
                            extendedKeyUsage = [];
                        }
                    } else if (oid === '2.5.29.15') {
                        let ku: BER;
                        try {
                            ku = readBER(valRec.content);
                        } catch {
                            throw new MeasurementKeyError(problem, `${label} has an invalid keyUsage extension!`);
                        }
                        const pad = ku.content[0] ?? 0;
                        const data = ku.content.subarray(1);
                        const totalBits = Math.max(0, data.length * 8 - pad);
                        const bits: boolean[] = [];
                        for (let bit = 0; bit < Math.max(9, totalBits); bit++) {
                            const byteVal = data[bit >> 3] ?? 0;
                            bits.push(bit < totalBits && (byteVal & (0x80 >> (bit & 7))) !== 0);
                        }
                        keyUsage = bits;
                    }
                }
            }
        }
    }

    return {
        raw,
        base64,
        thumbprint: toHex(hash('sha256', raw)),
        certificate,
        issuer,
        subject,
        notBefore,
        notAfter,
        isCA,
        basicConstraints,
        keyUsage,
        extendedKeyUsage,
        version: hasExplicitVersion && firstField.children[0] !== undefined ? Number(integerOf(firstField.children[0])) + 1 : 1,
    };
}

/** An extension of a certificate, as its DER gives it. */
interface X509Extension {
    readonly oid: string;
    readonly critical: boolean;
}

/**
 * The extensions of the given DER certificate, refusing one given twice before a parser keeps only one of them
 * (`TryReadExtensions`): its error, or the extensions. A certificate that can not be read is left to the parser to refuse.
 */
function readExtensions(raw: Uint8Array, label: string): readonly X509Extension[] | string {
    const read: X509Extension[] = [];

    try {
        const tbs = readBER(raw).children[0];
        for (const element of tbs?.children ?? []) {
            if (element.tagClass !== CONTEXT || element.tagNumber !== 3) continue;
            for (const extension of element.children[0]?.children ?? []) {
                const [oidRec, criticalRec] = extension.children;
                if (oidRec === undefined) throw new Error('No extension OID');
                let critical = false;
                if (extension.children.length === 3) {
                    if (criticalRec?.tagClass !== 0 || criticalRec.tagNumber !== TAG.boolean) throw new Error('No boolean');
                    critical = criticalRec.content[0] !== 0;
                }
                read.push({ oid: oidOf(oidRec), critical });
            }
        }
    } catch {
        return [];
    }

    for (const [index, extension] of read.entries())
        if (read.findIndex(other => other.oid === extension.oid) !== index)
            return `${label} repeats the extension '${extension.oid}'!`;

    return read;
}

/**
 * Why the given certificate breaks the structural rules of SPECIFICATION.md 14.1, if it does (`StructureProblemOf`): an
 * X.509 v3 certificate, of one signature algorithm inside and outside its TBSCertificate, marking only understood
 * extensions critical.
 */
function structureProblemOf(
    cert: InspectedX509Certificate,
    extensions: readonly X509Extension[],
    label: string,
): string | undefined {
    if (cert.version !== 3) return `${label} must be an X.509 v3 certificate!`;

    if (!bytesEqual(cert.certificate.signatureAlgorithm.encoded, cert.certificate.tbsAlgorithm.encoded))
        return `${label} names another signature algorithm inside its TBSCertificate than outside!`;

    for (const { oid, critical } of extensions)
        if (critical && !UNDERSTOOD_CRITICAL_EXTENSIONS.has(oid))
            return `${label} marks the extension '${oid}' critical, which a verifier does not evaluate!`;

    return undefined;
}

/** Whether the RSASSA-PSS parameters name SHA-256, SHA-384 or SHA-512, and MGF1 of the same hash. */
function isPSSOfSHA2(parameters: BER | undefined): boolean {
    try {
        if (parameters === undefined || !isSequence(parameters)) return false;
        const tagged = (n: number): BER | undefined =>
            parameters.children.find(child => child.tagClass === CONTEXT && child.tagNumber === n)?.children[0];
        const hashRec = tagged(0);
        const mgfRec = tagged(1);
        // Absent, the hash is SHA-1, and MGF1 of SHA-1.
        if (hashRec === undefined || mgfRec === undefined) return false;
        const hashOID = oidOf(required(hashRec.children[0], 'hash'));
        const mgfOID = oidOf(required(mgfRec.children[0], 'maskGenAlgorithm'));
        const mgfHash = oidOf(required(mgfRec.children[1]?.children[0], 'MGF1 hash'));
        return SHA2_HASHES.has(hashOID) && mgfOID === MGF1 && mgfHash === hashOID;
    } catch {
        return false;
    }
}

/** The bits of the modulus of an RSA SubjectPublicKeyInfo, 0 where it gives none. */
function rsaModulusBits(cert: InspectedX509Certificate): number {
    try {
        const modulus = required(readBER(cert.certificate.subjectPublicKeyInfo.key.content.subarray(1)).children[0], 'modulus');
        const value = integerOf(modulus);
        return value > 0n ? value.toString(2).length : 0;
    } catch {
        return 0;
    }
}

/**
 * Why the signature of the given certificate by the given issuer breaks the algorithm rules of SPECIFICATION.md 14.1, if it
 * does (`SignatureAlgorithmProblemOf`): a hash of SHA-256, SHA-384 or SHA-512 (or none, for EdDSA and ML-DSA), by a key of
 * an accepted algorithm, an RSA key of at least `MIN_RSA_MODULUS_BITS` bits.
 */
function signatureAlgorithmProblemOf(
    child: InspectedX509Certificate,
    issuer: InspectedX509Certificate,
    accepted: ReadonlySet<string>,
    label: string,
): string | undefined {
    const [signatureOIDRec, signatureParameters] = child.certificate.signatureAlgorithm.children;
    const signatureOID = signatureOIDRec === undefined ? '' : oidOf(signatureOIDRec);

    if (signatureOID === RSASSA_PSS) {
        if (!isPSSOfSHA2(signatureParameters))
            return `${label} is signed with RSASSA-PSS of a hash other than SHA-256, SHA-384 or SHA-512!`;
    } else if (!PERMITTED_CERTIFICATE_SIGNATURES.has(signatureOID))
        return `${label} is signed with the signature algorithm '${signatureOID}', which is not permitted!`;

    let keyAlgorithm: string | undefined;
    const keyOID = issuer.certificate.subjectPublicKeyInfo.algorithm;

    if (keyOID === RSA_ENCRYPTION || keyOID === RSASSA_PSS) {
        keyAlgorithm = RSA;

        const bits = rsaModulusBits(issuer);
        if (bits < MIN_RSA_MODULUS_BITS)
            return `${label} is signed by an RSA key of ${String(bits)} bits, fewer than ${String(MIN_RSA_MODULUS_BITS)}!`;
    } else {
        try {
            keyAlgorithm = parseSPKIMaterial(issuer.certificate.subjectPublicKeyInfo.record.encoded).algorithm;
        } catch {
            keyAlgorithm = undefined;
        }
    }

    if (keyAlgorithm === undefined || !accepted.has(keyAlgorithm))
        return `${label} is signed by a key of the algorithm '${keyAlgorithm ?? keyOID}', which the verifier does not accept!`;

    return undefined;
}

/** The certificates between the end-entity certificate and the CA certificate at the given position that are not self-issued. */
function intermediatesBelow(certificates: readonly InspectedX509Certificate[], position: number): number {
    let count = 0;
    for (let k = 1; k < position; k++) {
        const cert = required(certificates[k], 'Certificate in chain');
        if (!cert.subject.equivalentTo(cert.issuer)) count++;
    }
    return count;
}

function isCertificateValidAt(cert: InspectedX509Certificate, at: number | undefined): boolean {
    return at === undefined || (at >= cert.notBefore && at <= cert.notAfter);
}

function isIssuedAndSignedByCA(child: InspectedX509Certificate, issuer: InspectedX509Certificate): boolean {
    if (!child.issuer.equivalentTo(issuer.subject)) return false;
    if (!issuer.isCA) return false;
    if (issuer.keyUsage !== null && issuer.keyUsage[5] !== true) return false;
    return issuedBy(child.certificate, issuer.certificate);
}

interface VerifiedCertificateChainInfo {
    readonly chain: readonly string[];
    readonly thumbprints: readonly string[];
    readonly notBefore?: number;
    readonly notAfter?: number;
}

function verifyCertificateChain(
    chainValue: JSONValue | undefined,
    format: MeasurementKeyFormat,
    keyBytes: Uint8Array,
    canonicalKeyId: string,
    options: ParseMeasurementPublicKeyOptions,
): VerifiedCertificateChainInfo {
    let anchors: InspectedX509Certificate[] | undefined;

    const pins = options.trustedCertificates;
    if (pins !== undefined && (!Array.isArray(pins) || (pins.length === 0 && options.allowEmptyTrustedCertificates !== true)))
        throw new MeasurementKeyError('untrusted-certificate', 'Caller-trusted CA certificates must not be empty when supplied!');
    if (pins !== undefined && pins.length > 0) {
        anchors = pins.map((anchorText: string, index) => {
            const raw = decodeCanonicalBase64(anchorText, 'untrusted-certificate', 'A caller-trusted CA certificate');
            // Read before the parser, which would refuse a repeated extension in words of its own.
            const repeated = readExtensions(raw, 'A caller-trusted CA certificate');
            if (typeof repeated === 'string') throw new MeasurementKeyError('untrusted-certificate', repeated);
            return inspectX509Certificate(
                raw,
                anchorText,
                'untrusted-certificate',
                `Caller-trusted CA certificate ${String(index + 1)}`,
                {
                    invalid: message => `Invalid caller-trusted CA certificate: ${message}`,
                    notDER: 'A caller-trusted CA certificate must be a single DER-encoded X.509 certificate!',
                },
            );
        });
    }

    if (chainValue === undefined) {
        if (options.requireCertificateChain === true || anchors !== undefined)
            throw new MeasurementKeyError(
                'untrusted-certificate',
                'The measurement public key supplies no X.509 certificateChain!',
            );
        return { chain: Object.freeze([]), thumbprints: Object.freeze([]) };
    }

    if (!isArray(chainValue) || chainValue.length === 0)
        throw new MeasurementKeyError(
            'invalid-key',
            'The certificateChain of a measurement public key must be a non-empty JSON array!',
        );

    if (chainValue.length > MAX_CERTIFICATE_CHAIN_LENGTH)
        throw new MeasurementKeyError(
            'invalid-key',
            `The certificateChain of a measurement public key must not hold more than ${String(MAX_CERTIFICATE_CHAIN_LENGTH)} certificates!`,
        );

    const accepted = new Set(options.acceptedCertificateAlgorithms ?? DEFAULT_ACCEPTED_CERTIFICATE_ALGORITHMS);

    const certificates: InspectedX509Certificate[] = [];

    for (const [index, entry] of chainValue.entries()) {
        const label = `The certificate ${String(index + 1)} of the measurement public key`;

        if (typeof entry !== 'string') throw new MeasurementKeyError('invalid-key', `${label} must be canonical Base64!`);
        const raw = decodeCanonicalBase64(entry, 'invalid-key', label);

        // Read from the DER before the parser, which keeps only one of an extension given twice (14.1).
        const extensions = readExtensions(raw, label);
        if (typeof extensions === 'string') throw new MeasurementKeyError('invalid-key', extensions);

        const cert = inspectX509Certificate(raw, entry, 'invalid-key', label, {
            invalid: message => `${label} is invalid: ${message}`,
            notDER: `${label} must be DER encoded!`,
        });

        const structureError = structureProblemOf(cert, extensions, label);
        if (structureError !== undefined) throw new MeasurementKeyError('invalid-key', structureError);

        if (certificates.some(item => item.thumbprint === cert.thumbprint))
            throw new MeasurementKeyError('invalid-key', `${label} appears more than once in its certificateChain!`);

        if (
            index === 0 &&
            extensions.some(extension => extension.oid === EXTENDED_KEY_USAGE && extension.critical) &&
            !(cert.extendedKeyUsage ?? []).includes(ANY_EXTENDED_KEY_USAGE)
        )
            throw new MeasurementKeyError(
                'invalid-key',
                'The critical extendedKeyUsage of the end-entity measurement certificate must allow anyExtendedKeyUsage!',
            );

        certificates.push(cert);
    }

    const leaf = required(certificates[0], 'End-entity measurement certificate');
    const leafSPKI = leaf.certificate.subjectPublicKeyInfo.record.encoded;

    if (format === 'spki-der') {
        if (!bytesEqual(leafSPKI, keyBytes))
            throw new MeasurementKeyError(
                'invalid-key',
                'The first certificate of a measurement public key must be the one of the key!',
            );
    } else {
        const parsedLeafKey = parseSPKIMaterial(leafSPKI);
        if (parsedLeafKey.canonicalId !== canonicalKeyId)
            throw new MeasurementKeyError(
                'invalid-key',
                'The first certificate of a measurement public key must be the one of the key!',
            );
    }

    if (leaf.keyUsage !== null && leaf.keyUsage[0] !== true)
        throw new MeasurementKeyError('invalid-key', 'The end-entity measurement certificate does not allow digital signatures!');

    if (leaf.isCA)
        throw new MeasurementKeyError('invalid-key', 'The end-entity measurement certificate must not be a CA certificate!');

    let maxNotBefore = leaf.notBefore;
    let minNotAfter = leaf.notAfter;

    for (const [index, cert] of certificates.entries()) {
        if (cert.notBefore > maxNotBefore) maxNotBefore = cert.notBefore;
        if (cert.notAfter < minNotAfter) minNotAfter = cert.notAfter;
        if (!isCertificateValidAt(cert, options.at))
            throw new MeasurementKeyError(
                'invalid-key',
                `The certificate ${String(index + 1)} of the measurement public key is not valid at ${new Date(options.at ?? 0).toISOString()}!`,
            );
    }

    for (let i = 0; i < certificates.length - 1; i++) {
        const child = required(certificates[i], 'Certificate in chain');
        const issuer = required(certificates[i + 1], 'Issuer certificate in chain');

        const algorithmError = signatureAlgorithmProblemOf(
            child,
            issuer,
            accepted,
            `The certificate ${String(i + 1)} of the measurement public key`,
        );
        if (algorithmError !== undefined) throw new MeasurementKeyError('untrusted-certificate', algorithmError);

        if (!isIssuedAndSignedByCA(child, issuer))
            throw new MeasurementKeyError(
                'invalid-key',
                `The certificate ${String(i + 1)} of a measurement public key is not validly issued by the CA certificate ${String(i + 2)}!`,
            );
    }

    // The pathLenConstraint of every CA certificate (RFC 5280 6.1.4): the intermediate CA certificates below it, not self-issued.
    for (let j = 1; j < certificates.length; j++) {
        const pathLength = required(certificates[j], 'CA certificate in chain').basicConstraints;
        const below = intermediatesBelow(certificates, j);
        if (below > pathLength)
            throw new MeasurementKeyError(
                'invalid-key',
                `The certificate ${String(j + 1)} of the measurement public key allows ${String(pathLength)} intermediate CA certificates below it, but ${String(below)} follow!`,
            );
    }

    if (anchors !== undefined) {
        const last = required(certificates.at(-1), 'Root certificate in chain');
        const directMatch = anchors.find(anchor => bytesEqual(anchor.raw, last.raw) && isCertificateValidAt(anchor, options.at));
        if (directMatch === undefined) {
            const issuingAnchor = anchors.find(
                anchor => isCertificateValidAt(anchor, options.at) && isIssuedAndSignedByCA(last, anchor),
            );
            if (issuingAnchor === undefined)
                throw new MeasurementKeyError(
                    'untrusted-certificate',
                    'The measurement certificate chain does not terminate at a caller-trusted CA certificate!',
                );

            // A caller-trusted CA issuing the chain obeys the same rules (14.1).
            const anchorLabel = 'The caller-trusted CA certificate issuing the measurement certificate chain';
            const anchorExtensions = readExtensions(issuingAnchor.raw, anchorLabel);
            let anchorError =
                typeof anchorExtensions === 'string'
                    ? anchorExtensions
                    : structureProblemOf(issuingAnchor, anchorExtensions, anchorLabel);

            anchorError ??= signatureAlgorithmProblemOf(
                last,
                issuingAnchor,
                accepted,
                `The certificate ${String(certificates.length)} of the measurement public key`,
            );

            if (anchorError === undefined) {
                const below = intermediatesBelow(certificates, certificates.length);
                if (below > issuingAnchor.basicConstraints)
                    anchorError = `${anchorLabel} allows ${String(issuingAnchor.basicConstraints)} intermediate CA certificates below it, but ${String(below)} follow!`;
            }

            if (anchorError !== undefined) throw new MeasurementKeyError('untrusted-certificate', anchorError);

            if (issuingAnchor.notBefore > maxNotBefore) maxNotBefore = issuingAnchor.notBefore;
            if (issuingAnchor.notAfter < minNotAfter) minNotAfter = issuingAnchor.notAfter;
        }
    } else if (certificates.length < 2) {
        throw new MeasurementKeyError(
            'untrusted-certificate',
            'A certificateChain of one certificate has no issuing CA certificate in the chain or in trustedCertificates!',
        );
    }

    return {
        chain: Object.freeze(certificates.map(cert => cert.base64)),
        thumbprints: Object.freeze(certificates.map(cert => cert.thumbprint)),
        notBefore: maxNotBefore,
        notAfter: minNotAfter,
    };
}

function canonicalSignatureMethod(value: string): string | null {
    const trimmed = value.trim();
    if (trimmed.length === 0) return null;
    const predefined = PREDEFINED_SIGNATURE_METHODS.find(item => item.toLowerCase() === trimmed.toLowerCase());
    return predefined ?? trimmed;
}

function canonicalSignatureMethodsOf(value: JSONValue | undefined): readonly string[] {
    if (!isArray(value) || value.length === 0) return Object.freeze([]);
    const methods: string[] = [];
    for (const item of value) {
        if (typeof item === 'string') {
            const canonical = canonicalSignatureMethod(item);
            if (canonical !== null && !methods.some(existing => existing.toLowerCase() === canonical.toLowerCase()))
                methods.push(canonical);
        }
    }
    methods.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return Object.freeze(methods);
}

// ---- Public API ---------------------------------------------------------------------------------------------------

export function parseMeasurementPublicKey(
    value: JSONValue,
    format: MeasurementKeyFormat,
    options: ParseMeasurementPublicKeyOptions = {},
): MeasurementPublicKey {
    if (!(['spki-der', 'cose-key'] as readonly string[]).includes(format))
        throw new MeasurementKeyError('unsupported-key', 'Unknown measurement-key format');

    let json: JSONObject;
    let id: string;
    let keyText: string;

    {
        const idValue = isObject(value) ? get(value, '@id') : undefined;
        const keyValue = isObject(value) ? get(value, 'key') : undefined;
        if (!isObject(value) || typeof idValue !== 'string' || typeof keyValue !== 'string')
            throw new MeasurementKeyError('invalid-key', 'A measurement public key is a JSON object with an @id and a key!');
        json = value;
        id = idValue;
        keyText = keyValue;
    }

    const bytes = decodeCanonicalBase64(keyText, 'invalid-key', 'The key of a measurement public key');

    let idScheme: MeasurementPublicKey['idScheme'];
    let canonicalId: string;
    let normalizedValue: string;
    let encodings: readonly string[];
    let algorithm: string;

    try {
        if (format === 'spki-der') {
            const parsed = parseSPKIMaterial(bytes);
            if (id !== toHex(hash('sha256', bytes)))
                throw new MeasurementKeyError(
                    'invalid-key',
                    'The SHA-256 of the measurement SubjectPublicKeyInfo does not match its @id!',
                );
            idScheme = 'sha256-spki';
            canonicalId = parsed.canonicalId;
            normalizedValue = parsed.value;
            encodings = parsed.encodings;
            algorithm = parsed.algorithm;
        } else {
            let parsedCOSE: CoseKey;
            try {
                parsedCOSE = CoseKey.parse(bytes);
            } catch (error) {
                // In the words of WWCP_POI3, of its CBOR decoder too where it says the same.
                const message = error instanceof Error ? error.message : String(error);
                const trailing = /^(\d+) bytes follow the decoded item\./u.exec(message);
                throw new MeasurementKeyError(
                    'invalid-key',
                    `The measurement COSE key is invalid: ${trailing === null ? message : `${trailing[1] ?? ''} unexpected trailing byte(s) after the CBOR data item!`}`,
                );
            }
            if (parsedCOSE.isPrivate)
                throw new MeasurementKeyError(
                    'unsupported-key',
                    'A public COSE measurement key without private parts is required!',
                );

            let canonicalCOSE: CoseKey;

            if (parsedCOSE.keyType === KEY_TYPE_EC2) {
                const spec = parsedCOSE.curveId === null ? undefined : EC_BY_COSE_ID.get(parsedCOSE.curveId);
                if (
                    spec === undefined ||
                    spec.coseCurve === null ||
                    parsedCOSE.x?.length !== spec.fieldSize ||
                    parsedCOSE.y?.length !== spec.fieldSize
                )
                    throw new MeasurementKeyError(
                        'unsupported-key',
                        'Unsupported or malformed EC2 COSE measurement key curve or coordinate width!',
                    );
                const point = concatBytes(Uint8Array.of(0x04), parsedCOSE.x, parsedCOSE.y);
                const coords = decodeECPoint(spec, point);
                if (coords === null)
                    throw new MeasurementKeyError('invalid-key', `The measurement point is not on ${spec.curveName}!`);
                canonicalCOSE = CoseKey.fromCoordinates(spec.coseCurve, coords.x, coords.y);
                algorithm = spec.algorithm;
            } else if (parsedCOSE.keyType === KEY_TYPE_OKP) {
                if (parsedCOSE.curveId === null || parsedCOSE.y !== null || parsedCOSE.x === null)
                    throw new MeasurementKeyError('unsupported-key', 'Unsupported or malformed OKP COSE measurement key!');
                if (parsedCOSE.curveId !== 6 && parsedCOSE.curveId !== 7)
                    throw new MeasurementKeyError(
                        'unsupported-key',
                        'Only Ed25519 and Ed448 OKP COSE measurement keys are supported!',
                    );
                const isEd25519 = parsedCOSE.curveId === 6;
                const curveName = isEd25519 ? 'Ed25519' : 'Ed448';
                const expectedLength = isEd25519 ? 32 : 57;
                if (parsedCOSE.x.length !== expectedLength)
                    throw new MeasurementKeyError('unsupported-key', `Invalid ${curveName} COSE public key length!`);
                if (!isValidEdwardsRawKey(curveName, parsedCOSE.x))
                    throw new MeasurementKeyError('invalid-key', `The measurement key is not a valid ${curveName} public key!`);
                canonicalCOSE = CoseKey.fromOkpPublicKey(isEd25519 ? CoseCurves.Ed25519 : CoseCurves.Ed448, parsedCOSE.x);
                algorithm = isEd25519 ? 'EdDSA-Ed25519' : 'EdDSA-Ed448';
            } else if (parsedCOSE.keyType === KEY_TYPE_AKP) {
                const mldsa = parsedCOSE.algorithm === null ? undefined : MLDSA_BY_COSE_ID.get(parsedCOSE.algorithm.id);
                if (mldsa === undefined || parsedCOSE.pub?.length !== mldsa.publicKeyBytes)
                    throw new MeasurementKeyError(
                        'unsupported-key',
                        'Only public ML-DSA-44, ML-DSA-65 and ML-DSA-87 AKP COSE measurement keys are supported!',
                    );
                canonicalCOSE = CoseKey.fromAkpPublicKey(mldsa.coseAlgorithm, parsedCOSE.pub);
                algorithm = mldsa.name;
            } else {
                throw new MeasurementKeyError(
                    'unsupported-key',
                    `Unsupported COSE measurement key type '${String(parsedCOSE.keyType)}'!`,
                );
            }

            if (toBase64(parsedCOSE.toBytes()) !== toBase64(bytes) || id !== toHex(canonicalCOSE.thumbprint()))
                throw new MeasurementKeyError('invalid-key', 'The COSE key must be deterministic and match its thumbprint!');

            idScheme = 'sha256-cose-key-thumbprint';
            canonicalId = toHex(canonicalCOSE.thumbprint());
            normalizedValue = toBase64(canonicalCOSE.toBytes());
            encodings = COSE_ENCODINGS;
        }
    } catch (error) {
        if (error instanceof MeasurementKeyError) throw error;
        throw new MeasurementKeyError(
            'invalid-key',
            `Invalid measurement key: ${error instanceof Error ? error.message : String(error)}`,
        );
    }

    // A declared algorithm must be the one of the key, in the names of the specification, before the certificate chain is
    // read, as WWCP_POI3 refuses it (P12): a text other than the key's, and any other value, null as well.
    if (json['algorithm'] !== undefined && json['algorithm'] !== algorithm)
        throw new MeasurementKeyError('invalid-key', 'The declared measurement key algorithm does not match the key!');

    const chainInfo = verifyCertificateChain(json['certificateChain'], format, bytes, canonicalId, options);

    return Object.freeze({
        id,
        idScheme,
        canonicalId,
        sourceFormat: format,
        value: normalizedValue,
        encodings,
        algorithm,
        certificateChain: chainInfo.chain,
        certificateThumbprints: chainInfo.thumbprints,
        ...(chainInfo.notBefore === undefined ? {} : { certificateNotBefore: chainInfo.notBefore }),
        ...(chainInfo.notAfter === undefined ? {} : { certificateNotAfter: chainInfo.notAfter }),
    });
}

/** Re-verifies the original proof against an authorized context. Never searches other EVSEs, falls back across sources, or tries unrelated keys. */
export function verifyMeterKey(
    context: TrustContext,
    proof: JSONValue,
    request: VerifyMeterKeyRequest,
    trace?: VerificationTrace,
): VerifiedMeterKeyBinding {
    return verifyMeterAssignment(context, proof, request, trace).binding;
}

interface MeterAssignment {
    readonly binding: VerifiedMeterKeyBinding;
    readonly verified: VerifiedProof;
}

/** Internal. Reuse this single verification only for revocation checks of this candidate. */
export function verifyMeterAssignment(
    context: TrustContext,
    proof: JSONValue | ChargingStationProof,
    request: VerifyMeterKeyRequest,
    trace?: VerificationTrace,
): MeterAssignment {
    return traced(
        trace,
        'meter.binding',
        () => bindMeter(context, proof, request, trace),
        ({ binding }) => ({
            evaluatedAt: context.evaluatedAt,
            keyId: binding.key.canonicalId,
            commitId: binding.evidence.commitId,
            inputDigest: binding.evidence.treeRoot,
        }),
    );
}

// §14.1. Resolve the requested source before considering any keys or signature methods.
function selectMeasurementSigner(
    station: VerifiedChargingStation,
    meterSource: MeasurementKeySource,
    request: VerifyMeterKeyRequest,
): {
    chargingStationId: string;
    signerEntity: JSONObject;
    boundMeterId: string;
    boundSerial: string;
} {
    const chargingStationId = requireString(station.chargingStation, '@id');
    let signerEntity: JSONObject;
    let boundMeterId: string;
    let boundSerial: string;

    if (meterSource === 'evse-meter') {
        const evse = station.evses.find(item => item['@id'] === request.evseId);
        const meter = evse?.['energyMeter'];
        if (!isObject(meter))
            throw new MeasurementKeyError('missing-meter', 'The selected EVSE supplies no directly associated energy meter!');
        boundMeterId = typeof meter['@id'] === 'string' ? meter['@id'] : '';
        boundSerial = typeof meter['serialNumber'] === 'string' ? meter['serialNumber'] : '';
        if (
            boundMeterId.length === 0 ||
            boundSerial.length === 0 ||
            request.meterSerialNumber.trim() === '' ||
            boundSerial !== request.meterSerialNumber ||
            (request.meterId !== undefined && boundMeterId !== request.meterId)
        )
            throw new MeasurementKeyError(
                'identity-mismatch',
                'The signed meter identity does not match the selected EVSE meter!',
            );
        signerEntity = meter;
    } else if (meterSource === 'station-meter') {
        const rawStationMeters = station.chargingStation['energyMeters'];
        const stationMeters = isArray(rawStationMeters) ? rawStationMeters.filter(isObject) : [];
        if (stationMeters.length === 0)
            throw new MeasurementKeyError(
                'missing-meter',
                'The charging station of the selected EVSE supplies no station energy meters!',
            );
        if (request.meterSerialNumber.trim() === '')
            throw new MeasurementKeyError(
                'identity-mismatch',
                'The signed meter identity does not match any energy meter of the charging station!',
            );
        const matchingMeters = stationMeters.filter(meter => {
            const id = typeof meter['@id'] === 'string' ? meter['@id'] : '';
            const serial = typeof meter['serialNumber'] === 'string' ? meter['serialNumber'] : '';
            return (
                id.length > 0 && serial === request.meterSerialNumber && (request.meterId === undefined || id === request.meterId)
            );
        });
        if (matchingMeters.length === 0)
            throw new MeasurementKeyError(
                'identity-mismatch',
                'The signed meter identity does not match any energy meter of the charging station!',
            );
        if (matchingMeters.length > 1)
            throw new MeasurementKeyError('ambiguous-key', 'Select exactly one explicitly identified station energy meter!');
        signerEntity = required(matchingMeters[0], 'Selected station energy meter');
        boundMeterId = requireString(signerEntity, '@id');
        boundSerial = requireString(signerEntity, 'serialNumber');
    } else {
        const stationJSON = station.chargingStation;
        const hasStationKeys = isArray(stationJSON['publicKeys']) && stationJSON['publicKeys'].length > 0;
        const hasStationMethods = isArray(stationJSON['signatureMethods']) && stationJSON['signatureMethods'].length > 0;
        if (!hasStationKeys && !hasStationMethods)
            throw new MeasurementKeyError(
                'missing-meter',
                'The charging station of the selected EVSE supplies no station measurement keys!',
            );
        boundMeterId = chargingStationId;
        boundSerial = typeof stationJSON['serialNumber'] === 'string' ? stationJSON['serialNumber'] : '';
        if (
            boundMeterId.length === 0 ||
            boundSerial.length === 0 ||
            request.meterSerialNumber.trim() === '' ||
            boundSerial !== request.meterSerialNumber ||
            (request.meterId !== undefined && boundMeterId !== request.meterId)
        )
            throw new MeasurementKeyError('identity-mismatch', 'The signed meter identity does not match the charging station!');
        signerEntity = stationJSON;
    }

    return { chargingStationId, signerEntity, boundMeterId, boundSerial };
}

function selectSignatureMethod(
    signerEntity: JSONObject,
    request: VerifyMeterKeyRequest,
): {
    declaredMethods: readonly string[];
    matchedSignatureMethod: string | undefined;
} {
    const declaredMethods = canonicalSignatureMethodsOf(signerEntity['signatureMethods']);
    let matchedSignatureMethod: string | undefined;

    if (request.signatureMethod !== undefined) {
        const requestedCanonical = canonicalSignatureMethod(request.signatureMethod);
        if (requestedCanonical === null)
            throw new MeasurementKeyError('unsupported-signature-method', 'The requested signature method must not be empty!');
        const matched = declaredMethods.find(method => method.toLowerCase() === requestedCanonical.toLowerCase());
        if (matched === undefined)
            throw new MeasurementKeyError(
                'unsupported-signature-method',
                `The selected measurement signer does not declare the requested signature method '${requestedCanonical}'!`,
            );
        matchedSignatureMethod = matched;
    }

    return { declaredMethods, matchedSignatureMethod };
}

// Resolve exactly one key before checking its algorithm and certificate policy.
function selectMeasurementKey(
    signerEntity: JSONObject,
    request: VerifyMeterKeyRequest,
    context: TrustContext,
): MeasurementPublicKey {
    const all = signerEntity['publicKeys'];
    const keys = isArray(all)
        ? all.filter(item => request.keyId === undefined || (isObject(item) && item['@id'] === request.keyId))
        : [];
    if (keys.length !== 1)
        throw new MeasurementKeyError(
            'ambiguous-key',
            'Select exactly one explicitly identified meter key; no trial verification across keys!',
        );

    const key = parseMeasurementPublicKey(keys[0] ?? null, request.keyFormat, {
        at: context.evaluatedAt,
        ...(request.trustedCertificates === undefined ? {} : { trustedCertificates: request.trustedCertificates }),
        ...(request.allowEmptyTrustedCertificates === true ? { allowEmptyTrustedCertificates: true } : {}),
        ...(request.requireCertificateChain === undefined ? {} : { requireCertificateChain: request.requireCertificateChain }),
        ...(request.acceptedCertificateAlgorithms === undefined
            ? {}
            : { acceptedCertificateAlgorithms: request.acceptedCertificateAlgorithms }),
    });

    if (request.keyAlgorithm !== undefined && request.keyAlgorithm !== key.algorithm)
        throw new MeasurementKeyError('identity-mismatch', 'The selected meter key does not match the required algorithm!');

    return key;
}

function bindMeter(
    context: TrustContext,
    proof: JSONValue | ChargingStationProof,
    request: VerifyMeterKeyRequest,
    trace?: VerificationTrace,
): MeterAssignment {
    if (!(context instanceof TrustContext))
        throw new POIError('Meter-key authorization requires a TrustContext', { code: 'TRUST_REQUIRED' });

    const { meterSource = 'evse-meter' } = request;
    if (!(['evse-meter', 'station-meter', 'charging-station'] as readonly string[]).includes(meterSource))
        throw new POIError(`Unsupported measurement-key source '${meterSource}'`);

    const { station, verified } = verifyStationWithProof(context, proof, { evseId: request.evseId }, trace);
    if (station.verification.validUntil < context.evaluatedAt)
        throw new POIError('The certified-key observation is no longer current', { code: 'INVALID_TIME' });

    const { chargingStationId, signerEntity, boundMeterId, boundSerial } = selectMeasurementSigner(station, meterSource, request);
    const { declaredMethods, matchedSignatureMethod } = selectSignatureMethod(signerEntity, request);
    const key = selectMeasurementKey(signerEntity, request, context);
    const validUntil =
        key.certificateNotAfter !== undefined && key.certificateNotAfter < station.verification.validUntil
            ? key.certificateNotAfter
            : station.verification.validUntil;

    const certificateTrust: MeasurementCertificateTrust =
        key.certificateChain.length === 0
            ? 'none'
            : (request.trustedCertificates?.length ?? 0) > 0
              ? 'ca-anchored'
              : 'chain-verified';

    const binding: VerifiedMeterKeyBinding = Object.freeze({
        evseId: request.evseId,
        chargingStationId,
        meterSource,
        meterId: boundMeterId,
        meterSerialNumber: boundSerial,
        signatureMethods: declaredMethods,
        ...(matchedSignatureMethod === undefined ? {} : { signatureMethod: matchedSignatureMethod }),
        certificateTrust,
        key,
        evidence: Object.freeze({
            roamingNetworkId: context.roamingNetworkId,
            roamingNetworkOperatorId: context.roamingNetworkOperatorId,
            commitId: station.commitId,
            revision: station.revision,
            treeRoot: etagToText(station.eTag),
            keyStatementDigest: context.keyStatementDigest,
            verifiedAt: station.verification.at,
            validUntil,
            association: 'current-snapshot',
        }),
    });
    return { binding, verified };
}
