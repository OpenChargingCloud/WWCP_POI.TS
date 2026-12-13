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
    [39, 'MLDSA44-Ed25519-SHA512',    ml_dsa44, ed25519],
    [46, 'MLDSA65-ECDSA-P384-SHA512', ml_dsa65, p384],
    [48, 'MLDSA65-Ed25519-SHA512',    ml_dsa65, ed25519],
    [49, 'MLDSA87-ECDSA-P384-SHA512', ml_dsa87, p384],
    [51, 'MLDSA87-Ed448-SHAKE256',    ml_dsa87, ed448]
] as const;

function spki(oid: number, raw: Uint8Array, parameters = Buffer.alloc(0)): Buffer {
    const length = (n: number): Buffer => Buffer.of(0x82, n >> 8, n & 255);
    return Buffer.concat([Buffer.of(0x30), length(raw.length + 17 + parameters.length),
        Buffer.of(0x30, 10 + parameters.length, 6, 8, 43, 6, 1, 5, 5, 7, 6, oid), parameters,
        Buffer.of(3), length(raw.length + 1), Buffer.of(0), raw]);
}

const json = (der: Buffer): { '@id': string; key: string } => ({
    '@id': createHash('sha256').update(der).digest('hex'), key: der.toString('base64')
});

describe.each(profiles)('RFC 10073 id-alg-%i %s', (oid, algorithm, pq, curve) => {
    const first = pq.keygen(Buffer.alloc(32, oid)).publicKey;
    const second = curve === p384 ? p384.getPublicKey(Buffer.alloc(48, oid), false)
        : curve.getPublicKey(Buffer.alloc(curve === ed448 ? 57 : 32, oid));
    const raw = Buffer.concat([first, second]);
    const der = spki(oid, raw);
    const key = json(der);

    test('preserves one exact DER identity in the network and meter binding', () => {
        expect(measurementKeyError(der, [])).toBeUndefined();
        expect(parseMeasurementPublicKey(key, 'spki-der')).toMatchObject({
            algorithm, value: key.key, id: key['@id'], canonicalId: key['@id'],
            idScheme: 'sha256-spki', encodings: ['SubjectPublicKeyInfo', 'DER', 'base64']
        });
        expect(() => signatureAlgorithm(algorithm)).toThrow();
        expect(() => parseMeasurementPublicKey(key, 'cose-key')).toThrow();
        // A declared algorithm must be the one of the key (P12).
        expect(parseMeasurementPublicKey({ ...key, algorithm }, 'spki-der')).toMatchObject({ algorithm });
        expect(() => parseMeasurementPublicKey({ ...key, algorithm: 'ML-DSA-44' }, 'spki-der'))
            .toThrow('The declared measurement key algorithm does not match the key!');
    });

    test('rejects malformed DER and component encodings even with a recomputed fingerprint', () => {
        const pad = Buffer.from(der);
        pad[20] = 1;
        const highTag = Buffer.concat([Buffer.of(0x3f, 16), der.subarray(1)]);
        const longLength = Buffer.concat([Buffer.of(0x30, 0x83, 0), der.subarray(2)]);
        for (const bad of [pad, highTag, longLength, Buffer.concat([der, Buffer.of(0)]),
            spki(oid, raw, Buffer.of(5, 0)), spki(oid === 39 ? 48 : 39, raw),
            spki(oid, Buffer.concat([Buffer.alloc(first.length), second])),
            spki(oid, first), spki(oid, raw.subarray(1)), spki(oid, Buffer.concat([second, first])),
            spki(oid, Buffer.concat([first, Buffer.alloc(second.length)])),
            spki(oid, Buffer.concat([first, Buffer.alloc(second.length, 255)]))]) {
            expect(measurementKeyError(bad, [])).toBeDefined();
            expect(() => parseMeasurementPublicKey(json(bad), 'spki-der')).toThrow();
        }
        // A low tag number written in the high form is refused as BouncyCastle refuses it.
        expect(measurementKeyError(highTag, [])).toBe(
            'A measurement public key must be a SubjectPublicKeyInfo: corrupted stream - high tag number < 31 found');
    });

    test('neither component may change under the original ID', () => {
        for (const offset of [0, first.length]) {
            const changed = Buffer.from(raw);
            changed[offset] = (changed[offset] ?? 0) ^ 1;
            expect(() => parseMeasurementPublicKey({ ...key, key: json(spki(oid, changed)).key }, 'spki-der')).toThrow();
        }
    });
});
