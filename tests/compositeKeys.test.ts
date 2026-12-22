import { createHash } from 'node:crypto';
import { describe, expect, test } from 'vitest';
import { ed25519 } from '@noble/curves/ed25519.js';
import { ed448 } from '@noble/curves/ed448.js';
import { p384 } from '@noble/curves/nist.js';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { signatureAlgorithm } from '../src/crypto/signature.ts';
import { parseMeasurementPublicKey } from '../src/index.ts';
import { measurementKeyError } from '../src/network/measurementPublicKey.ts';

const profiles = [
    [39, 'MLDSA44-Ed25519-SHA512', ml_dsa44, ed25519],
    [46, 'MLDSA65-ECDSA-P384-SHA512', ml_dsa65, p384],
    [48, 'MLDSA65-Ed25519-SHA512', ml_dsa65, ed25519],
    [49, 'MLDSA87-ECDSA-P384-SHA512', ml_dsa87, p384],
    [51, 'MLDSA87-Ed448-SHAKE256', ml_dsa87, ed448],
] as const;

function spki(oid: number, raw: Uint8Array, parameters = Buffer.alloc(0)): Buffer {
    const length = (n: number): Buffer => Buffer.of(0x82, n >> 8, n & 255);
    return Buffer.concat([
        Buffer.of(0x30),
        length(raw.length + 17 + parameters.length),
        Buffer.of(0x30, 10 + parameters.length, 6, 8, 43, 6, 1, 5, 5, 7, 6, oid),
        parameters,
        Buffer.of(3),
        length(raw.length + 1),
        Buffer.of(0),
        raw,
    ]);
}

const json = (der: Buffer): { '@id': string; key: string } => ({
    '@id': createHash('sha256').update(der).digest('hex'),
    key: der.toString('base64'),
});

describe.each(profiles)('RFC 10073 id-alg-%i %s', (oid, algorithm, pq, curve) => {
    const first = pq.keygen(Buffer.alloc(32, oid)).publicKey;
    const second =
        curve === p384
            ? p384.getPublicKey(Buffer.alloc(48, oid), false)
            : curve.getPublicKey(Buffer.alloc(curve === ed448 ? 57 : 32, oid));
    const raw = Buffer.concat([first, second]);
    const der = spki(oid, raw);
    const key = json(der);
    const component = curve === p384 ? 'P384' : curve === ed448 ? 'Ed448' : 'Ed25519';

    test('preserves one exact DER identity in the network and meter binding', () => {
        expect(measurementKeyError(der, [])).toBeUndefined();
        expect(parseMeasurementPublicKey(key, 'spki-der')).toMatchObject({
            algorithm,
            value: key.key,
            id: key['@id'],
            canonicalId: key['@id'],
            idScheme: 'sha256-spki',
            encodings: ['SubjectPublicKeyInfo', 'DER', 'base64'],
        });
        expect(() => signatureAlgorithm(algorithm)).toThrow(`Unknown or noncanonical signature algorithm '${algorithm}'!`);
        expect(() => parseMeasurementPublicKey(key, 'cose-key')).toThrow(
            /^The measurement COSE key is invalid: \d+ unexpected trailing byte\(s\) after the CBOR data item!$/u,
        );
        // A declared algorithm must be the one of the key (P12).
        expect(parseMeasurementPublicKey({ ...key, algorithm }, 'spki-der')).toMatchObject({ algorithm });
        expect(() => parseMeasurementPublicKey({ ...key, algorithm: 'ML-DSA-44' }, 'spki-der')).toThrow(
            'The declared measurement key algorithm does not match the key!',
        );
    });

    test('rejects malformed DER and component encodings even with a recomputed fingerprint', () => {
        const pad = Buffer.from(der);
        pad[20] = 1;
        const highTag = Buffer.concat([Buffer.of(0x3f, 16), der.subarray(1)]);
        const longLength = Buffer.concat([Buffer.of(0x30, 0x83, 0), der.subarray(2)]);
        const notDER = 'A measurement SubjectPublicKeyInfo must be DER encoded, and nothing after it!';
        const length = 'Invalid measurement key: Invalid composite public key length';
        const invalidComponent = `Invalid measurement key: Invalid ${component} component`;
        for (const [bad, reason] of [
            [
                pad,
                /^A measurement SubjectPublicKeyInfo (must be DER encoded, and nothing after it|bit string must have zero unused pad bits)!$/u,
            ],
            [highTag, 'corrupted stream - high tag number < 31 found'],
            [longLength, notDER],
            [Buffer.concat([der, Buffer.of(0)]), 'extra data found after object'],
            [
                spki(oid, raw, Buffer.of(5, 0)),
                'Invalid measurement key: Composite SPKI requires DER, absent parameters and zero unused bits',
            ],
            [spki(oid === 39 ? 48 : 39, raw), length],
            [spki(oid, Buffer.concat([Buffer.alloc(first.length), second])), 'Invalid measurement key: Empty ML-DSA component'],
            [spki(oid, first), length],
            [spki(oid, raw.subarray(1)), length],
            [spki(oid, Buffer.concat([second, first])), invalidComponent],
            [spki(oid, Buffer.concat([first, Buffer.alloc(second.length)])), invalidComponent],
            [spki(oid, Buffer.concat([first, Buffer.alloc(second.length, 255)])), invalidComponent],
        ] as const) {
            expect(measurementKeyError(bad, [])).toBeDefined();
            expect(() => parseMeasurementPublicKey(json(bad), 'spki-der')).toThrow(reason);
        }
        // A low tag number written in the high form is refused as BouncyCastle refuses it.
        expect(measurementKeyError(highTag, [])).toBe(
            'A measurement public key must be a SubjectPublicKeyInfo: corrupted stream - high tag number < 31 found',
        );
    });

    test('neither component may change under the original ID', () => {
        // The ML-DSA component of another key no longer matches the @id; the traditional one is no point of its curve.
        for (const [offset, reason] of [
            [0, 'The SHA-256 of the measurement SubjectPublicKeyInfo does not match its @id!'],
            [first.length, `Invalid measurement key: Invalid ${component} component`],
        ] as const) {
            const changed = Buffer.from(raw);
            changed[offset] = (changed[offset] ?? 0) ^ 1;
            expect(() => parseMeasurementPublicKey({ ...key, key: json(spki(oid, changed)).key }, 'spki-der')).toThrow(reason);
        }
    });
});
