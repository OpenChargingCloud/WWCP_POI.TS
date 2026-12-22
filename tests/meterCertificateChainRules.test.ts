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

// The X.509 rules of a certificateChain of a measurement public key (SPECIFICATION.md 14.1), as WWCP_POI bab34e7 checks
// them in MeterCertificateChainRuleTests: the certificates built here in DER, signed by keys of node:crypto.

import { constants, createECDH, generateKeyPairSync, randomBytes, sign, type KeyObject } from 'node:crypto';
import { compositePublicKeyFor, mldsaPublicKeyFor, mldsaSign } from '@vanaheimr/cose';
import { describe, expect, it } from 'vitest';

import {
    DEFAULT_ACCEPTED_CERTIFICATE_ALGORITHMS,
    MeasurementKeyError,
    parseMeasurementPublicKey,
    toBase64,
    toHex,
    hash,
    type JSONObject,
    type MeasurementKeyProblem,
} from '../src/index.ts';

// ---- DER ----------------------------------------------------------------------------------------------------------------

const concat = (parts: readonly Uint8Array[]): Uint8Array => {
    const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
    let offset = 0;
    for (const part of parts) {
        out.set(part, offset);
        offset += part.length;
    }
    return out;
};

const lengthOf = (n: number): number[] =>
    n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : n < 0x10000 ? [0x82, n >> 8, n & 0xff] : [0x83, n >> 16, (n >> 8) & 0xff, n & 0xff];

const tlv = (tag: number, ...parts: Uint8Array[]): Uint8Array => {
    const content = concat(parts);
    return concat([Uint8Array.from([tag, ...lengthOf(content.length)]), content]);
};
const seq = (...parts: Uint8Array[]): Uint8Array => tlv(0x30, ...parts);
const set = (...parts: Uint8Array[]): Uint8Array => tlv(0x31, ...parts);
const ctx = (n: number, ...parts: Uint8Array[]): Uint8Array => tlv(0xa0 | n, ...parts);
const bool = (value: boolean): Uint8Array => tlv(0x01, Uint8Array.of(value ? 0xff : 0x00));
const NULL = Uint8Array.of(0x05, 0x00);
const octets = (content: Uint8Array): Uint8Array => tlv(0x04, content);
const bitString = (content: Uint8Array): Uint8Array => tlv(0x03, Uint8Array.of(0), content);
const text = (value: string): Uint8Array => new TextEncoder().encode(value);

const int = (value: number): Uint8Array => {
    const bytes: number[] = [];
    let n = value;
    do {
        bytes.unshift(n & 0xff);
        n = Math.floor(n / 256);
    } while (n > 0);
    if ((bytes[0] ?? 0) & 0x80) bytes.unshift(0);
    return tlv(0x02, Uint8Array.from(bytes));
};

const oid = (dotted: string): Uint8Array => {
    const [first = 0, second = 0, ...rest] = dotted.split('.').map(Number);
    const bytes: number[] = [first * 40 + second];
    for (const arc of rest) {
        const encoded: number[] = [arc & 0x7f];
        for (let n = Math.floor(arc / 128); n > 0; n = Math.floor(n / 128)) encoded.unshift((n & 0x7f) | 0x80);
        bytes.push(...encoded);
    }
    return tlv(0x06, Uint8Array.from(bytes));
};

const nameOf = (cn: string): Uint8Array => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, text(cn)))));
const utcTime = (value: string): Uint8Array => tlv(0x17, text(value));

// ---- Keys, algorithms and certificates ----------------------------------------------------------------------------------

type KeyKind = 'p256' | 'k1' | 'ed25519' | 'ed448' | 'rsa1024' | 'rsa2048' | 'mldsa65';

interface TestKey {
    readonly kind: KeyKind;
    /** The private key of node:crypto, or for ML-DSA the seed of @vanaheimr/cose, which Node 22 lacks ML-DSA for. */
    readonly privateKey: KeyObject | Uint8Array;
    readonly spki: Uint8Array;
}

const keys = new Map<KeyKind, TestKey[]>();

/** A new key of the given kind, or the n-th one made before. */
function keyOf(kind: KeyKind, n = 0): TestKey {
    const made = keys.get(kind) ?? [];
    keys.set(kind, made);
    while (made.length <= n) {
        if (kind === 'mldsa65') {
            const seed = Uint8Array.from(randomBytes(32));
            made.push({
                kind,
                privateKey: seed,
                spki: seq(seq(oid('2.16.840.1.101.3.4.3.18')), bitString(mldsaPublicKeyFor('ML-DSA-65', seed))),
            });
            continue;
        }
        const pair =
            kind === 'p256'
                ? generateKeyPairSync('ec', { namedCurve: 'P-256' })
                : kind === 'k1'
                  ? generateKeyPairSync('ec', { namedCurve: 'secp256k1' })
                  : kind === 'ed25519'
                    ? generateKeyPairSync('ed25519')
                    : kind === 'ed448'
                      ? generateKeyPairSync('ed448')
                      : kind === 'rsa1024'
                        ? generateKeyPairSync('rsa', { modulusLength: 1024 })
                        : generateKeyPairSync('rsa', { modulusLength: 2048 });
        made.push({
            kind,
            privateKey: pair.privateKey,
            spki: Uint8Array.from(pair.publicKey.export({ type: 'spki', format: 'der' })),
        });
    }
    return made[n] as TestKey;
}

type Hash = 'sha1' | 'sha256' | 'sha384' | 'sha512';

const HASH_OID: Record<Hash, string> = {
    sha1: '1.3.14.3.2.26',
    sha256: '2.16.840.1.101.3.4.2.1',
    sha384: '2.16.840.1.101.3.4.2.2',
    sha512: '2.16.840.1.101.3.4.2.3',
};

/** The PSS parameters of the given hash, its MGF1 of the given one. */
const pssParameters = (h: Hash, mgf: Hash = h): Uint8Array =>
    seq(
        ctx(0, seq(oid(HASH_OID[h]), NULL)),
        ctx(1, seq(oid('1.2.840.113549.1.1.8'), seq(oid(HASH_OID[mgf]), NULL))),
        ctx(2, int(32)),
    );

/** The AlgorithmIdentifier of a signature by the given key. */
function signatureAlgorithmOf(key: TestKey, h: Hash, pss?: { readonly hash: Hash; readonly mgf: Hash }): Uint8Array {
    switch (key.kind) {
        case 'p256':
        case 'k1':
            return seq(
                oid(
                    {
                        sha1: '1.2.840.10045.4.1',
                        sha256: '1.2.840.10045.4.3.2',
                        sha384: '1.2.840.10045.4.3.3',
                        sha512: '1.2.840.10045.4.3.4',
                    }[h],
                ),
            );
        case 'ed25519':
            return seq(oid('1.3.101.112'));
        case 'ed448':
            return seq(oid('1.3.101.113'));
        case 'mldsa65':
            return seq(oid('2.16.840.1.101.3.4.3.18'));
        default:
            return pss !== undefined
                ? seq(oid('1.2.840.113549.1.1.10'), pssParameters(pss.hash, pss.mgf))
                : seq(
                      oid(
                          {
                              sha1: '1.2.840.113549.1.1.5',
                              sha256: '1.2.840.113549.1.1.11',
                              sha384: '1.2.840.113549.1.1.12',
                              sha512: '1.2.840.113549.1.1.13',
                          }[h],
                      ),
                      NULL,
                  );
    }
}

function signatureOf(key: TestKey, data: Uint8Array, h: Hash, pss?: { readonly hash: Hash }): Uint8Array {
    if (key.privateKey instanceof Uint8Array) return mldsaSign('ML-DSA-65', data, key.privateKey);
    switch (key.kind) {
        case 'ed25519':
        case 'ed448':
            return Uint8Array.from(sign(null, data, key.privateKey));
        case 'rsa1024':
        case 'rsa2048':
            return pss !== undefined
                ? Uint8Array.from(
                      sign(pss.hash, data, { key: key.privateKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }),
                  )
                : Uint8Array.from(sign(h, data, key.privateKey));
        default:
            return Uint8Array.from(sign(h, data, key.privateKey));
    }
}

const extension = (id: string, value: Uint8Array, critical = false): Uint8Array =>
    critical ? seq(oid(id), bool(true), octets(value)) : seq(oid(id), octets(value));

const basicConstraints = (pathLen?: number): Uint8Array =>
    extension('2.5.29.19', pathLen === undefined ? seq(bool(true)) : seq(bool(true), int(pathLen)), true);

const extendedKeyUsage = (critical: boolean, ...usages: string[]): Uint8Array =>
    extension('2.5.29.37', seq(...usages.map(oid)), critical);

const certificatePolicies = (critical: boolean): Uint8Array => extension('2.5.29.32', seq(seq(oid('2.5.29.32.0'))), critical);

const subjectAltName = (dns: string): Uint8Array => extension('2.5.29.17', seq(tlv(0x82, text(dns))));

interface CertificateOptions {
    readonly notBefore?: string;
    readonly notAfter?: string;
    readonly subject: string;
    readonly issuer: string;
    readonly key: TestKey;
    readonly issuerKey: TestKey;
    readonly ca?: boolean;
    readonly pathLen?: number;
    readonly version?: 1 | 3;
    readonly extensions?: readonly Uint8Array[];
    readonly hash?: Hash;
    readonly tbsHash?: Hash;
    readonly pss?: { readonly hash: Hash; readonly mgf: Hash };
}

let serial = 1;

function certificate(options: CertificateOptions): Uint8Array {
    const h = options.hash ?? 'sha256';
    const outerAlg = signatureAlgorithmOf(options.issuerKey, h, options.pss);
    const tbsAlg =
        options.tbsHash === undefined ? outerAlg : signatureAlgorithmOf(options.issuerKey, options.tbsHash, options.pss);
    const extensions = [...(options.ca === true ? [basicConstraints(options.pathLen)] : []), ...(options.extensions ?? [])];

    const tbs = seq(
        ...(options.version === 1 ? [] : [ctx(0, int(2))]),
        int(serial++),
        tbsAlg,
        nameOf(options.issuer),
        seq(utcTime(options.notBefore ?? '260101000000Z'), utcTime(options.notAfter ?? '361231235959Z')),
        nameOf(options.subject),
        options.key.spki,
        ...(extensions.length > 0 ? [ctx(3, seq(...extensions))] : []),
    );

    return seq(tbs, outerAlg, bitString(signatureOf(options.issuerKey, tbs, h, options.pss)));
}

// Independent SPKIs for all prime curves in section 14.1. OpenSSL supplies the generator points.
const curves: [string, string, boolean][] = [
    ['secp256r1', '1.2.840.10045.3.1.7', true],
    ['secp384r1', '1.3.132.0.34', true],
    ['secp521r1', '1.3.132.0.35', true],
    ['secp256k1', '1.3.132.0.10', true],
    ['secp192r1', '1.2.840.10045.3.1.1', false],
    ['secp192k1', '1.3.132.0.31', false],
    ['secp224r1', '1.3.132.0.33', false],
    ['secp224k1', '1.3.132.0.32', false],
    ...[256, 320, 384, 512].flatMap((bits, i): [string, string, boolean][] => [
        ['brainpoolP' + String(bits) + 'r1', '1.3.36.3.3.2.8.1.1.' + String(7 + 2 * i), true],
        ['brainpoolP' + String(bits) + 't1', '1.3.36.3.3.2.8.1.1.' + String(8 + 2 * i), false],
    ]),
];

function primePoint(name: string, compressed: boolean): Buffer {
    const key = createECDH(name === 'secp256r1' ? 'prime256v1' : name === 'secp192r1' ? 'prime192v1' : name);
    key.setPrivateKey(Buffer.from([1]));
    return key.getPublicKey(undefined, compressed ? 'compressed' : 'uncompressed');
}

function parsePoint(id: string, point: Uint8Array): ReturnType<typeof parseMeasurementPublicKey> {
    const spki = seq(seq(oid('1.2.840.10045.2.1'), oid(id)), bitString(point));
    return parseMeasurementPublicKey({ '@id': toHex(hash('sha256', spki)), key: toBase64(spki) }, 'spki-der');
}

it('matches compressed and uncompressed SPKIs on all sixteen prime curves and round trips COSE curves', () => {
    for (const [name, id, cose] of curves) {
        const plain = parsePoint(id, primePoint(name, false));
        const compact = parsePoint(id, primePoint(name, true));
        expect(plain.algorithm).toBe('ECDSA-' + name);
        expect(compact.canonicalId).toBe(plain.canonicalId);
        if (cose) {
            const decoded = parseMeasurementPublicKey({ '@id': plain.canonicalId, key: plain.value }, 'cose-key');
            expect(decoded.algorithm).toBe(plain.algorithm);
            expect(decoded.canonicalId).toBe(plain.canonicalId);
        }
    }
});

it('rejects invalid prime curve points even with a matching SPKI digest', () => {
    for (const [name, id] of curves) {
        const point = primePoint(name, false);
        point[0] = 6;
        expect(() => parsePoint(id, point)).toThrow(MeasurementKeyError);
        point[0] = 4;
        point.fill(0, 1);
        expect(() => parsePoint(id, point)).toThrow(MeasurementKeyError);
    }
    expect(() => parsePoint('1.3.132.0.999', primePoint('secp256r1', false))).toThrow(MeasurementKeyError);
});

const modernProfiles: [string, string, Uint8Array][] = [
    [
        'EdDSA-Ed25519',
        '1.3.101.112',
        generateKeyPairSync('ed25519').publicKey.export({ format: 'der', type: 'spki' }).subarray(-32),
    ],
    ['EdDSA-Ed448', '1.3.101.113', generateKeyPairSync('ed448').publicKey.export({ format: 'der', type: 'spki' }).subarray(-57)],
    ['ML-DSA-44', '2.16.840.1.101.3.4.3.17', mldsaPublicKeyFor('ML-DSA-44', new Uint8Array(32))],
    ['ML-DSA-65', '2.16.840.1.101.3.4.3.18', mldsaPublicKeyFor('ML-DSA-65', new Uint8Array(32))],
    ['ML-DSA-87', '2.16.840.1.101.3.4.3.19', mldsaPublicKeyFor('ML-DSA-87', new Uint8Array(32))],
];

function parseModernSPKI(id: string, key: Uint8Array, parameters = false): ReturnType<typeof parseMeasurementPublicKey> {
    const spki = seq(parameters ? seq(oid(id), NULL) : seq(oid(id)), bitString(key));
    return parseMeasurementPublicKey({ '@id': toHex(hash('sha256', spki)), key: toBase64(spki) }, 'spki-der');
}

it('round trips both Edwards curves and all three ML-DSA profiles through SPKI and COSE', () => {
    for (const [algorithm, id, key] of modernProfiles) {
        const parsed = parseModernSPKI(id, key);
        expect(parsed.algorithm).toBe(algorithm);
        const cose = parseMeasurementPublicKey({ '@id': parsed.canonicalId, key: parsed.value }, 'cose-key');
        expect(cose.algorithm).toBe(algorithm);
        expect(cose.canonicalId).toBe(parsed.canonicalId);
    }
});

it('refuses truncated Edwards and ML-DSA keys, explicit NULL parameters and small-order Edwards keys', () => {
    for (const [algorithm, id, key] of modernProfiles) {
        expect(() => parseModernSPKI(id, key.subarray(1))).toThrow(MeasurementKeyError);
        expect(() => parseModernSPKI(id, key, true)).toThrow(MeasurementKeyError);
        if (algorithm.startsWith('EdDSA'))
            expect(() => parseModernSPKI(id, new Uint8Array(key.length))).toThrow(MeasurementKeyError);
    }
});

const LEAF = keyOf('p256', 0);
const ROOT = keyOf('p256', 1);

const root = (options: Partial<CertificateOptions> = {}): Uint8Array =>
    certificate({ subject: 'Root CA', issuer: 'Root CA', key: ROOT, issuerKey: ROOT, ca: true, ...options });

const leaf = (options: Partial<CertificateOptions> = {}): Uint8Array =>
    certificate({ subject: 'meter-1', issuer: 'Root CA', key: LEAF, issuerKey: ROOT, ...options });

function keyJSON(...chain: readonly Uint8Array[]): JSONObject {
    return {
        '@id': toHex(hash('sha256', LEAF.spki)),
        key: toBase64(LEAF.spki),
        certificateChain: chain.map(cert => toBase64(cert)),
    };
}

function externalIssuer(at: number): ReturnType<typeof parseMeasurementPublicKey> {
    const issuer = root({ notBefore: '270101000000Z', notAfter: '280101000000Z' });
    return parseMeasurementPublicKey(keyJSON(leaf()), 'spki-der', { at, trustedCertificates: [toBase64(issuer)] });
}

it('includes both external CA validity bounds in the verified certificate interval', () => {
    const start = Date.UTC(2027, 0, 1);
    const end = Date.UTC(2028, 0, 1);
    for (const at of [start, end])
        expect(externalIssuer(at)).toMatchObject({ certificateNotBefore: start, certificateNotAfter: end });
});

it('refuses an external CA one millisecond outside its validity even with a valid leaf', () => {
    for (const at of [Date.UTC(2027, 0, 1) - 1, Date.UTC(2028, 0, 1) + 1])
        expect(() => externalIssuer(at)).toThrow(/caller-trusted CA/);
});

interface Checks {
    readonly trusted?: readonly Uint8Array[];
    readonly accepted?: readonly string[];
}

function parse(key: JSONObject, checks: Checks = {}): void {
    parseMeasurementPublicKey(key, 'spki-der', {
        ...(checks.trusted === undefined ? {} : { trustedCertificates: checks.trusted.map(cert => toBase64(cert)) }),
        ...(checks.accepted === undefined ? {} : { acceptedCertificateAlgorithms: checks.accepted }),
    });
}

function accepted(key: JSONObject, checks: Checks = {}): void {
    expect(() => {
        parse(key, checks);
    }).not.toThrow();
}

function refused(key: JSONObject, problem: MeasurementKeyProblem, error: string, checks: Checks = {}): void {
    try {
        parse(key, checks);
    } catch (e) {
        expect(e).toBeInstanceOf(MeasurementKeyError);
        expect((e as MeasurementKeyError).message).toBe(error);
        expect((e as MeasurementKeyError).code).toBe(problem);
        return;
    }
    expect.fail(`Accepted, but expected: ${error}`);
}

const ANCHOR_LABEL = 'The caller-trusted CA certificate issuing the measurement certificate chain';

describe('X.509 rules of a meter certificate chain (SPECIFICATION.md 14.1, WWCP_POI bab34e7)', () => {
    it('binds a composite leaf byte for byte while the CA uses its independent ECDSA profile', () => {
        const material = compositePublicKeyFor('MLDSA44-Ed25519-SHA512', new Uint8Array(64).fill(17));
        const spki = seq(seq(oid('1.3.6.1.5.5.7.6.39')), bitString(material));
        const ca = root();
        const key = {
            '@id': toHex(hash('sha256', spki)),
            key: toBase64(spki),
            certificateChain: [toBase64(leaf({ key: { ...LEAF, spki } })), toBase64(ca)],
        };
        accepted(key, { trusted: [ca], accepted: ['ECDSA-secp256r1'] });
        expect(() => {
            parse(key, { trusted: [ca], accepted: ['MLDSA44-Ed25519-SHA512'] });
        }).toThrow();
        const changed = Uint8Array.from(spki);
        changed[21] = (changed[21] ?? 0) ^ 1;
        expect(() => {
            parse({ ...key, '@id': toHex(hash('sha256', changed)), key: toBase64(changed) });
        }).toThrow(/first certificate/);
    });

    it('holds at most four certificates', () => {
        const intermediate1 = certificate({
            subject: 'CA 1',
            issuer: 'Root CA',
            key: keyOf('p256', 2),
            issuerKey: ROOT,
            ca: true,
        });
        const intermediate2 = certificate({
            subject: 'CA 2',
            issuer: 'CA 1',
            key: keyOf('p256', 3),
            issuerKey: keyOf('p256', 2),
            ca: true,
        });
        const meter = certificate({ subject: 'meter-1', issuer: 'CA 2', key: LEAF, issuerKey: keyOf('p256', 3) });

        accepted(keyJSON(meter, intermediate2, intermediate1, root()));
        refused(
            keyJSON(meter, intermediate2, intermediate1, root(), root()),
            'invalid-key',
            'The certificateChain of a measurement public key must not hold more than 4 certificates!',
        );
    });

    it('gives a certificate once', () => {
        const rootCertificate = root();
        refused(
            keyJSON(leaf(), rootCertificate, rootCertificate),
            'invalid-key',
            'The certificate 3 of the measurement public key appears more than once in its certificateChain!',
        );
    });

    it('takes X.509 v3 certificates only, of one signature algorithm and no repeated extension', () => {
        refused(
            keyJSON(leaf({ version: 1 }), root()),
            'invalid-key',
            'The certificate 1 of the measurement public key must be an X.509 v3 certificate!',
        );

        refused(
            keyJSON(leaf({ tbsHash: 'sha384' }), root()),
            'invalid-key',
            'The certificate 1 of the measurement public key names another signature algorithm inside its TBSCertificate than outside!',
        );

        refused(
            keyJSON(leaf({ extensions: [subjectAltName('a.example'), subjectAltName('b.example')] }), root()),
            'invalid-key',
            "The certificate 1 of the measurement public key repeats the extension '2.5.29.17'!",
        );

        refused(
            keyJSON(leaf(), root({ extensions: [basicConstraints()] })),
            'invalid-key',
            "The certificate 2 of the measurement public key repeats the extension '2.5.29.19'!",
        );
    });

    it('marks only understood extensions critical', () => {
        accepted(keyJSON(leaf({ extensions: [certificatePolicies(false)] }), root()));

        refused(
            keyJSON(leaf({ extensions: [certificatePolicies(true)] }), root()),
            'invalid-key',
            "The certificate 1 of the measurement public key marks the extension '2.5.29.32' critical, which a verifier does not evaluate!",
        );

        refused(
            keyJSON(leaf(), root({ extensions: [certificatePolicies(true)] })),
            'invalid-key',
            "The certificate 2 of the measurement public key marks the extension '2.5.29.32' critical, which a verifier does not evaluate!",
        );
    });

    it('limits the intermediate CAs below a CA by its pathLenConstraint, not counting self-issued ones', () => {
        const intermediate = certificate({
            subject: 'CA 1',
            issuer: 'Root CA',
            key: keyOf('p256', 2),
            issuerKey: ROOT,
            ca: true,
        });
        const meter = certificate({ subject: 'meter-1', issuer: 'CA 1', key: LEAF, issuerKey: keyOf('p256', 2) });

        accepted(keyJSON(meter, intermediate, root({ pathLen: 1 })));
        refused(
            keyJSON(meter, intermediate, root({ pathLen: 0 })),
            'invalid-key',
            'The certificate 3 of the measurement public key allows 0 intermediate CA certificates below it, but 1 follow!',
        );

        // A self-issued intermediate, as of a key rollover of the root, is not counted.
        const rollover = certificate({ subject: 'Root CA', issuer: 'Root CA', key: keyOf('p256', 2), issuerKey: ROOT, ca: true });
        const byRolled = certificate({ subject: 'meter-1', issuer: 'Root CA', key: LEAF, issuerKey: keyOf('p256', 2) });
        accepted(keyJSON(byRolled, rollover, root({ pathLen: 0 })));
    });

    it('limits the intermediate CAs below a caller-trusted CA by its pathLenConstraint as well', () => {
        const intermediate = certificate({
            subject: 'CA 1',
            issuer: 'Root CA',
            key: keyOf('p256', 2),
            issuerKey: ROOT,
            ca: true,
        });
        const meter = certificate({ subject: 'meter-1', issuer: 'CA 1', key: LEAF, issuerKey: keyOf('p256', 2) });

        accepted(keyJSON(meter, intermediate), { trusted: [root({ pathLen: 1 })] });
        refused(
            keyJSON(meter, intermediate),
            'untrusted-certificate',
            `${ANCHOR_LABEL} allows 0 intermediate CA certificates below it, but 1 follow!`,
            { trusted: [root({ pathLen: 0 })] },
        );
    });

    it('takes no CA certificate as the end-entity certificate', () => {
        refused(
            keyJSON(leaf({ ca: true }), root()),
            'invalid-key',
            'The end-entity measurement certificate must not be a CA certificate!',
        );
    });

    it('takes a critical extendedKeyUsage of the end-entity certificate only allowing any usage', () => {
        accepted(keyJSON(leaf({ extensions: [extendedKeyUsage(false, '1.3.6.1.5.5.7.3.2')] }), root()));
        accepted(keyJSON(leaf({ extensions: [extendedKeyUsage(true, '1.3.6.1.5.5.7.3.2', '2.5.29.37.0')] }), root()));

        refused(
            keyJSON(leaf({ extensions: [extendedKeyUsage(true, '1.3.6.1.5.5.7.3.2')] }), root()),
            'invalid-key',
            'The critical extendedKeyUsage of the end-entity measurement certificate must allow anyExtendedKeyUsage!',
        );
    });

    it('takes certificates signed with SHA-2 only', () => {
        accepted(keyJSON(leaf({ hash: 'sha384' }), root()));

        refused(
            keyJSON(leaf({ hash: 'sha1' }), root()),
            'untrusted-certificate',
            "The certificate 1 of the measurement public key is signed with the signature algorithm '1.2.840.10045.4.1', which is not permitted!",
        );
    });

    it('takes certificates signed by RSA keys of at least 2048 bits, with PKCS #1 v1.5 or PSS of SHA-2', () => {
        const rsa = keyOf('rsa2048');
        const rsaRoot = (options: Partial<CertificateOptions> = {}): Uint8Array =>
            certificate({ subject: 'Root CA', issuer: 'Root CA', key: rsa, issuerKey: rsa, ca: true, ...options });

        accepted(keyJSON(leaf({ issuerKey: rsa }), rsaRoot()));
        const hashes = ['sha256', 'sha384', 'sha512'] as const;
        for (const hash of hashes) {
            accepted(keyJSON(leaf({ issuerKey: rsa, hash }), rsaRoot()));
            accepted(keyJSON(leaf({ issuerKey: rsa, pss: { hash, mgf: hash } }), rsaRoot()));
            for (const mgf of hashes)
                if (mgf !== hash)
                    refused(
                        keyJSON(leaf({ issuerKey: rsa, pss: { hash, mgf } }), rsaRoot()),
                        'untrusted-certificate',
                        'The certificate 1 of the measurement public key is signed with RSASSA-PSS of a hash other than SHA-256, SHA-384 or SHA-512!',
                    );
        }

        refused(
            keyJSON(leaf({ issuerKey: rsa, pss: { hash: 'sha1', mgf: 'sha1' } }), rsaRoot()),
            'untrusted-certificate',
            'The certificate 1 of the measurement public key is signed with RSASSA-PSS of a hash other than SHA-256, SHA-384 or SHA-512!',
        );

        const weak = keyOf('rsa1024');
        refused(
            keyJSON(
                leaf({ issuerKey: weak }),
                certificate({ subject: 'Root CA', issuer: 'Root CA', key: weak, issuerKey: weak, ca: true }),
            ),
            'untrusted-certificate',
            'The certificate 1 of the measurement public key is signed by an RSA key of 1024 bits, fewer than 2048!',
        );
    });

    it('takes certificates signed by keys of the algorithms the verifier accepts', () => {
        const k1 = keyOf('k1');
        const k1Root = certificate({ subject: 'Root CA', issuer: 'Root CA', key: k1, issuerKey: k1, ca: true });
        const byK1 = leaf({ issuerKey: k1 });

        refused(
            keyJSON(byK1, k1Root),
            'untrusted-certificate',
            "The certificate 1 of the measurement public key is signed by a key of the algorithm 'ECDSA-secp256k1', which the verifier does not accept!",
        );
        accepted(keyJSON(byK1, k1Root), { accepted: [...DEFAULT_ACCEPTED_CERTIFICATE_ALGORITHMS, 'ECDSA-secp256k1'] });

        refused(
            keyJSON(leaf(), root()),
            'untrusted-certificate',
            "The certificate 1 of the measurement public key is signed by a key of the algorithm 'ECDSA-secp256r1', which the verifier does not accept!",
            { accepted: ['EdDSA-Ed25519'] },
        );

        const ed = keyOf('ed25519');
        accepted(
            keyJSON(
                leaf({ issuerKey: ed }),
                certificate({ subject: 'Root CA', issuer: 'Root CA', key: ed, issuerKey: ed, ca: true }),
            ),
        );
    });

    it('takes certificates an ML-DSA CA signs', () => {
        const mldsa = keyOf('mldsa65');
        accepted(
            keyJSON(
                leaf({ issuerKey: mldsa }),
                certificate({ subject: 'Root CA', issuer: 'Root CA', key: mldsa, issuerKey: mldsa, ca: true }),
            ),
        );
    });

    it('takes a caller-trusted CA issuing the chain only obeying the same rules', () => {
        accepted(keyJSON(leaf()), { trusted: [root()] });

        refused(
            keyJSON(leaf()),
            'untrusted-certificate',
            `${ANCHOR_LABEL} marks the extension '2.5.29.32' critical, which a verifier does not evaluate!`,
            { trusted: [root({ extensions: [certificatePolicies(true)] })] },
        );

        // Read for a repeated extension before it is parsed, as WWCP_POI d6252bb does.
        refused(keyJSON(leaf()), 'untrusted-certificate', "A caller-trusted CA certificate repeats the extension '2.5.29.19'!", {
            trusted: [root({ extensions: [basicConstraints()] })],
        });

        const weak = keyOf('rsa1024');
        refused(
            keyJSON(leaf({ issuerKey: weak })),
            'untrusted-certificate',
            'The certificate 1 of the measurement public key is signed by an RSA key of 1024 bits, fewer than 2048!',
            { trusted: [certificate({ subject: 'Root CA', issuer: 'Root CA', key: weak, issuerKey: weak, ca: true })] },
        );

        refused(
            keyJSON(leaf({ hash: 'sha1' })),
            'untrusted-certificate',
            "The certificate 1 of the measurement public key is signed with the signature algorithm '1.2.840.10045.4.1', which is not permitted!",
            { trusted: [root()] },
        );

        // A chain ending in the trusted certificate itself is not checked against it again.
        const trustedRoot = root();
        accepted(keyJSON(leaf(), trustedRoot), { trusted: [trustedRoot] });
    });
});

it('checks Ed448 issuers against the local certificate algorithm policy', () => {
    const issuer = keyOf('ed448');
    const chain = keyJSON(leaf({ issuerKey: issuer }), root({ key: issuer, issuerKey: issuer }));
    accepted(chain);
    expect(() => {
        parse(chain, { accepted: ['EdDSA-Ed25519'] });
    }).toThrow(/EdDSA-Ed448/);
});

it('distinguishes omitted certificate pins from an explicitly empty local pin set', () => {
    const chain = keyJSON(leaf(), root());
    accepted(chain);
    expect(() => {
        parse(chain, { trusted: [] });
    }).toThrow(/must not be empty/);
});
