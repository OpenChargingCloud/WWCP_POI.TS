import { createPrivateKey, generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, expect, test } from 'vitest';
import { CoseAlgorithms, CoseCurves, CoseKey } from '@vanaheimr/cose';
import {
    HISTORICAL_METER_EVIDENCE_CONTEXT,
    verifyHistoricalMeterEvidence,
    check,
    parseJSON,
    isObject,
    KeyStatement,
    TrustAnchor,
    TrustContext,
    verifyMeterKey,
    parseMeasurementPublicKey,
    MeasurementKeyError,
    toBase64,
    toHex,
    clone,
    Attestation,
    SigningKeyCertificate,
    ChargingStationProof,
    etagToJSON,
    hash,
} from '../src/index.ts';
import type { JSONObject } from '../src/index.ts';
import {
    CHECKPOINT_CONTEXT,
    CHECKPOINT_PROOF_CONTEXT,
    CHECKPOINT_SIGNATURE_CONTEXT,
    canonicalJSONBytes,
    leafHash,
    SignatureRoles,
} from '../src/index.ts';

const raw = parseJSON(readFileSync(new URL('./vectors/meter-session.json', import.meta.url), 'utf8')) as JSONObject;
const metadata = JSON.parse(readFileSync(new URL('./vectors/meter-session-meta.json', import.meta.url), 'utf8')) as {
    generatedAt: string;
};
const evidence = raw['poiEvidence'] as JSONObject;
const bootstrap = evidence['bootstrap'] as JSONObject;
const anchor = TrustAnchor.parse(bootstrap['trustAnchor'] as string);
const operator = bootstrap['keyStatement'] as JSONObject;
const statement = KeyStatement.parse(operator['keyStatement']);
const context = TrustContext.create(anchor, statement, { trustedIdentityKeyIds: anchor.keys, at: metadata.generatedAt });
const request = { evseId: 'DE*POI*E1*1', meterSerialNumber: 'CHARGY-POI-METER-001', keyFormat: 'spki-der' as const };
const proof = evidence['chargingStationProof'] ?? null;

const fixtureKey = (seed: number): ReturnType<typeof createPrivateKey> =>
    createPrivateKey({
        key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32, seed)]),
        type: 'pkcs8',
        format: 'der',
    });
function reattest(changedProof: JSONObject, commitId?: string): JSONObject {
    const root = ChargingStationProof.parse(changedProof).calculate().eTag;
    const commit = commitId ?? toHex(hash('sha256', root.digest));
    changedProof['commitId'] = commit;
    changedProof['revision'] = 2;
    const attestations = changedProof['attestations'] as JSONObject[];
    for (const [index, attestation] of attestations.entries()) {
        attestation['eTag'] = etagToJSON(root);
        attestation['commitId'] = commit;
        attestation['revision'] = 2;
        attestation['value'] = sign(
            null,
            Attestation.parse(attestation).signingBytes(),
            fixtureKey(index === 0 ? 42 : 44),
        ).toString('base64');
    }
    return changedProof;
}

function signerFixture(): { changed: JSONObject; station: JSONObject; meter: JSONObject } {
    const changed = clone(proof) as JSONObject;
    const operators = (changed['roamingNetwork'] as JSONObject)['chargingStationOperators'] as JSONObject[];
    const pools = operators[0]?.['chargingPools'] as JSONObject[];
    const leaves = (pools[0]?.['chargingStations'] as JSONObject)['@leaves'] as JSONObject[];
    const station = leaves[0]?.['@entity'] as JSONObject;
    const meter = (station['EVSEs'] as JSONObject[])[0]?.['energyMeter'] as JSONObject;
    return { changed, station, meter };
}

function publishedVersion(commitId: string, instant: string): JSONObject {
    const changed = clone(proof) as JSONObject;
    const attestations = changed['attestations'] as JSONObject[];
    for (const attestation of attestations) {
        attestation['signedAt'] = instant;
        attestation['validUntil'] = new Date(Date.parse(instant) + 1000).toISOString();
    }
    reattest(changed, commitId);
    const network = changed['roamingNetwork'] as JSONObject;
    const rno = network['operator'] as JSONObject;
    const root = ChargingStationProof.parse(changed).calculate().eTag;
    const leaf = { commitId, revision: 2, eTags: [etagToJSON(root, 'hex')] };
    const content = {
        '@context': CHECKPOINT_CONTEXT,
        ...leaf,
        epoch: 1,
        sequence: 0,
        roamingNetworkId: anchor.id,
        createdAt: metadata.generatedAt,
        commits: { '@merkleRoot': toHex(leafHash('sha256', canonicalJSONBytes(leaf))), '@size': 1 },
    };
    const checkpointId = toHex(hash('sha256', canonicalJSONBytes(content)));
    const checkpoint = { '@id': checkpointId, ...content };
    const signatures = attestations.map((att, index) => {
        const fields = {
            role: SignatureRoles.RoamingNetworkOperator,
            signer: rno['@id'] as string,
            signedAt: metadata.generatedAt,
            algorithm: 'Ed25519',
            keyId: att['keyId'] as string,
        };
        const bytes = canonicalJSONBytes({ '@context': CHECKPOINT_SIGNATURE_CONTEXT, ...fields, checkpoint });
        return { ...fields, value: sign(null, bytes, fixtureKey(index === 0 ? 42 : 44)).toString('base64') };
    });
    return {
        chargingStationProof: changed,
        checkpoints: [{ checkpoint: { ...checkpoint, signatures }, operator: rno }],
        commitProof: { '@context': CHECKPOINT_PROOF_CONTEXT, checkpointId, leaf, '@index': 0, '@size': 1, '@auditPath': [] },
    };
}

describe('Measurement keys from a locally authorized EVSE proof', () => {
    test('requires deterministic public COSE material and exact EC2, OKP and AKP widths', () => {
        const seed = new Uint8Array(32).fill(1);
        const keys = [
            CoseKey.fromPrivateScalar(CoseCurves.P256, seed),
            CoseKey.fromOkpPrivateKey(CoseCurves.Ed25519, seed),
            CoseKey.fromAkpSeed(CoseAlgorithms.MLDSA65, seed),
        ];
        for (const privateKey of keys) {
            const key = privateKey.publicKey();
            const id = toHex(key.thumbprint());
            const parse = (bytes: Uint8Array): ReturnType<typeof parseMeasurementPublicKey> =>
                parseMeasurementPublicKey({ '@id': id, key: toBase64(bytes) }, 'cose-key');
            const bytes = key.toBytes();
            expect(parse(bytes).canonicalId).toBe(id);
            expect(() => parse(privateKey.toBytes())).toThrow(/private parts/);
            // Encode the first label (1) with a redundant integer byte, retaining the original key.
            expect(bytes[1]).toBe(1);
            expect(() => parse(Uint8Array.of(bytes[0] ?? 0, 0x18, ...bytes.slice(1)))).toThrow(MeasurementKeyError);
            // Shorten the final byte string (EC2 y, OKP x or AKP pub) while preserving valid CBOR.
            const width = key.y?.length ?? key.x?.length ?? key.pub?.length;
            if (width === undefined || width === 0) throw new Error('Missing fixture key material');
            const short = bytes.slice(0, -1);
            const lastLengthByte = bytes.length - width - 1;
            expect(bytes[lastLengthByte]).toBe(width & 255);
            short[lastLengthByte] = (width - 1) & 255;
            expect(() => parse(short)).toThrow(MeasurementKeyError);
        }
    });

    test('resolves an explicit station meter ID when serial numbers coincide', () => {
        const { changed, station, meter } = signerFixture();
        station['energyMeters'] = ['A', 'B'].map(id => ({ ...meter, '@id': 'DE*POI*' + id }));
        const signed = reattest(changed);
        const selection = { ...request, meterSource: 'station-meter' as const };
        expect(verifyMeterKey(context, signed, { ...selection, meterId: 'DE*POI*B' }).meterId).toBe('DE*POI*B');
        expect(check(() => verifyMeterKey(context, signed, selection))).toMatchObject({ reasonCode: 'METER_KEY_AMBIGUOUS' });
        expect(check(() => verifyMeterKey(context, signed, { ...selection, meterId: 'C' }))).toMatchObject({
            reasonCode: 'METER_IDENTITY_MISMATCH',
        });
    });

    test('refuses undeclared meter sources instead of defaulting to the EVSE', () => {
        for (const meterSource of [null, 'elsewhere', '']) {
            const invalid = { ...request, meterSource } as unknown as typeof request;
            expect(() => verifyMeterKey(context, proof, invalid)).toThrow(/Unsupported measurement-key source/);
        }
    });

    test('normalizes all predefined measurement methods and trimmed extensions', () => {
        const { changed, meter } = signerFixture();
        const methods = [
            'OCMF',
            'EDL40',
            'AlfenCrypt01',
            'AlfenCrypt03',
            'ChargePointCrypt01',
            'EMHCrypt01',
            'MennekesCrypt01',
            'PCDF',
            'Vendor',
        ];
        meter['signatureMethods'] = methods.map(name => (name === 'Vendor' ? ' Vendor ' : name.toLowerCase()));
        const signed = reattest(changed);
        for (const method of methods)
            expect(verifyMeterKey(context, signed, { ...request, signatureMethod: method.toUpperCase() }).signatureMethod).toBe(
                method,
            );
        for (const signatureMethod of [' ', 'unknown'])
            expect(check(() => verifyMeterKey(context, signed, { ...request, signatureMethod }))).toMatchObject({
                reasonCode: 'METER_SIGNATURE_METHOD_UNSUPPORTED',
            });
    });

    test('selects the ordinally lowest commit for equal keys regardless of input order', () => {
        const versions = ['f', '1', 'a'].map(c => ({ chargingStationProof: reattest(clone(proof) as JSONObject, c.repeat(64)) }));
        for (const order of [versions, [...versions].reverse(), versions.slice(1)]) {
            const result = verifyHistoricalMeterEvidence(
                context,
                {
                    '@context': HISTORICAL_METER_EVIDENCE_CONTEXT,
                    EVSEId: request.evseId,
                    versions: order,
                },
                { ...request, measurementTimes: [context.evaluatedAt, context.evaluatedAt] },
            );
            expect(result.bindings.map(b => b.evidence.commitId)).toEqual(['1'.repeat(64)]);
        }
    });

    test('rejects conflicting checkpoint coordinates across independently valid selected versions', () => {
        const times = [context.evaluatedAt - 4000, context.evaluatedAt - 2000];
        const versions = times.map((time, i) => publishedVersion(String(i + 1).repeat(64), new Date(time).toISOString()));
        const history = { '@context': HISTORICAL_METER_EVIDENCE_CONTEXT, EVSEId: request.evseId, versions };
        for (const time of times)
            expect(
                verifyHistoricalMeterEvidence(context, history, { ...request, measurementTimes: [time] }).versions[0]
                    ?.publication,
            ).toBe('rno-checkpoint');
        expect(
            check(() => verifyHistoricalMeterEvidence(context, history, { ...request, measurementTimes: times })),
        ).toMatchObject({ reasonCode: 'CHECKPOINT_CONFLICT' });
    });

    test.each([
        [{ meterSerialNumber: '  ' }, 'METER_IDENTITY_MISMATCH'],
        [{ meterId: 'DE*POI*M9999' }, 'METER_IDENTITY_MISMATCH'],
        [{ keyId: '00'.repeat(32) }, 'METER_KEY_AMBIGUOUS'],
        [{ signatureMethod: ' ' }, 'METER_SIGNATURE_METHOD_UNSUPPORTED'],
        [{ meterSource: 'station-meter' }, 'METER_MISSING'],
        [{ meterSource: 'charging-station' }, 'METER_MISSING'],
    ] as const)('refuses mismatched signer constraints %o without fallback', (selection, reasonCode) => {
        expect(check(() => verifyMeterKey(context, proof, { ...request, ...selection }))).toMatchObject({
            ok: false,
            reasonCode,
        });
    });

    test('binds exactly the selected meter and key with conservative snapshot freshness', () => {
        const binding = verifyMeterKey(context, proof, request);
        expect(binding.meterId).toBe('DE*POI*M1');
        expect(binding.evidence.association).toBe('current-snapshot');
        expect(binding.evidence.verifiedAt).toBe(Date.parse(metadata.generatedAt));
        expect(binding.evidence.validUntil).toBeLessThan(context.validUntil);
        expect(binding.key.idScheme).toBe('sha256-spki');
        expect(binding.key.canonicalId).not.toBe(binding.key.id);
        expect(Object.isFrozen(binding.evidence)).toBe(true);
        expect(Object.isFrozen(binding.key.encodings)).toBe(true);
    });
    test('a short-lived certified signing key caps the observation even when its root attestation lasts longer', () => {
        const changed = clone(proof) as JSONObject;
        const network = changed['roamingNetwork'] as JSONObject;
        const rno = network['operator'] as JSONObject;
        const certificates = rno['signingKeyCertificates'] as JSONObject[];
        const first = certificates[0];
        if (first === undefined) throw new Error('Missing signing certificate');
        (first['signingKey'] as JSONObject)['notAfter'] = new Date(Date.parse(metadata.generatedAt) + 1000).toISOString();
        const privateKey = (seed: number): ReturnType<typeof createPrivateKey> =>
            createPrivateKey({
                key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32, seed)]),
                type: 'pkcs8',
                format: 'der',
            });
        first['value'] = sign(null, SigningKeyCertificate.parse(first).signingBytes(), privateKey(41)).toString('base64');
        const root = ChargingStationProof.parse(changed).calculate().eTag;
        const commit = toHex(hash('sha256', root.digest));
        changed['commitId'] = commit;
        changed['revision'] = 2;
        const attestations = changed['attestations'] as JSONObject[];
        for (const [index, attestation] of attestations.entries()) {
            attestation['eTag'] = etagToJSON(root);
            attestation['commitId'] = commit;
            attestation['revision'] = 2;
            attestation['value'] = sign(
                null,
                Attestation.parse(attestation).signingBytes(),
                privateKey(index === 0 ? 42 : 44),
            ).toString('base64');
        }
        const binding = verifyMeterKey(context, changed, request);
        expect(binding.evidence.validUntil).toBe(Date.parse(metadata.generatedAt) + 1000);
    });
    test('never looks for another EVSE or a different meter/key until signatures happen to work', () => {
        expect(() => verifyMeterKey(context, proof, { ...request, evseId: 'FOREIGN' })).toThrow();
        expect(() => verifyMeterKey(context, proof, { ...request, meterSerialNumber: 'FOREIGN' })).toThrow(/identity/);
        expect(() => verifyMeterKey(context, proof, { ...request, meterId: 'FOREIGN' })).toThrow(/identity/);
        expect(() => verifyMeterKey(context, proof, { ...request, keyId: 'FOREIGN' })).toThrow(/exactly one/);
    });
    test('canonical identity agrees between SPKI and COSE without conflating declared ID schemes', () => {
        const binding = verifyMeterKey(context, proof, request);
        const cose = CoseKey.parse(Uint8Array.from(Buffer.from(binding.key.value, 'base64')));
        const other = parseMeasurementPublicKey({ '@id': toHex(cose.thumbprint()), key: toBase64(cose.toBytes()) }, 'cose-key');
        expect(other.canonicalId).toBe(binding.key.canonicalId);
        expect(other.idScheme).toBe('sha256-cose-key-thumbprint');
        expect(other.value).toBe(binding.key.value);
        expect(other.id).not.toBe(binding.key.id);
    });
    test('rejects substituted material, invalid fingerprints, trailing DER and wrong format', () => {
        const binding = verifyMeterKey(context, proof, request);
        const key = { '@id': binding.key.id, key: raw['publicKey'] ?? null };
        expect(() => parseMeasurementPublicKey({ ...key, '@id': 'ff'.repeat(32) }, 'spki-der')).toThrow(
            'The SHA-256 of the measurement SubjectPublicKeyInfo does not match its @id!',
        );
        expect(() => parseMeasurementPublicKey({ ...key, key: binding.key.value }, 'spki-der')).toThrow();
        expect(() => parseMeasurementPublicKey(key, 'cose-key')).toThrow();
        expect(() =>
            parseMeasurementPublicKey(
                {
                    ...key,
                    key: Buffer.concat([Buffer.from(raw['publicKey'] as string, 'base64'), Buffer.from([0])]).toString('base64'),
                },
                'spki-der',
            ),
        ).toThrow();
    });
    test('rejects modified proof data, expired attestations and insufficient local trust', () => {
        const changed = parseJSON(
            readFileSync(new URL('./vectors/meter-session.json', import.meta.url), 'utf8').replace(
                'Chargy POI demo station',
                'forged station',
            ),
        );
        if (!isObject(changed) || !isObject(changed['poiEvidence'])) throw new Error('Invalid test vector');
        expect(() =>
            verifyMeterKey(context, (changed['poiEvidence'] as JSONObject)['chargingStationProof'] ?? null, request),
        ).toThrow();
        const later = TrustContext.create(anchor, statement, {
            trustedIdentityKeyIds: anchor.keys,
            at: Date.parse(metadata.generatedAt) + 25 * 3600000,
        });
        expect(() => verifyMeterKey(later, proof, request)).toThrow();
        expect(() =>
            TrustContext.create(anchor, statement, { trustedIdentityKeyIds: anchor.keys.slice(0, 1), at: metadata.generatedAt }),
        ).toThrow();
    });

    test('normalizes P-384, Brainpool, secp192r1, Ed25519 and ML-DSA-65 measurement keys and rejects RSA', () => {
        const spkiJSON = (spkiBase64: string): JSONObject => ({
            '@id': toHex(hash('sha256', Uint8Array.from(Buffer.from(spkiBase64, 'base64')))),
            key: spkiBase64,
        });

        const p384 = generateKeyPairSync('ec', { namedCurve: 'secp384r1' })
            .publicKey.export({ format: 'der', type: 'spki' })
            .toString('base64');
        const bp256 =
            'MFowFAYHKoZIzj0CAQYJKyQDAwIIAQEHA0IABDV9AFOLcLqADE3SsPvVE2d3jAkO6jKlCi3A76DSP4aqBFNaRN+89/4Pz9ZkXJhX9Gpw4YwsI7Hb5qrD/ks+kvQ=';
        const ed25519 = generateKeyPairSync('ed25519').publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
        const mldsaCose = CoseKey.fromAkpSeed(CoseAlgorithms.MLDSA65, new Uint8Array(32).fill(0x5a)).publicKey();
        const mldsaPub = mldsaCose.pub ?? new Uint8Array(0);
        const mldsaSPKI = Buffer.concat([
            Buffer.from('308207b2300b0609608648016503040312038207a100', 'hex'),
            Buffer.from(mldsaPub),
        ]).toString('base64');

        for (const [spkiBase64, expectedAlg] of [
            [p384, 'ECDSA-secp384r1'],
            [bp256, 'ECDSA-brainpoolP256r1'],
            [ed25519, 'EdDSA-Ed25519'],
            [mldsaSPKI, 'ML-DSA-65'],
        ] as const) {
            const fromSPKI = parseMeasurementPublicKey(spkiJSON(spkiBase64), 'spki-der');
            expect(fromSPKI.algorithm).toBe(expectedAlg);
            expect(fromSPKI.encodings).toEqual(['COSE_Key', 'CBOR', 'base64']);
            const fromCOSE = parseMeasurementPublicKey({ '@id': fromSPKI.canonicalId, key: fromSPKI.value }, 'cose-key');
            expect(fromCOSE.canonicalId).toBe(fromSPKI.canonicalId);
            expect(fromCOSE.value).toBe(fromSPKI.value);
            expect(fromCOSE.algorithm).toBe(expectedAlg);
        }

        // secp192r1 compressed and uncompressed SPKIs normalize to the same canonical uncompressed SPKI DER
        const p192Uncompressed =
            'MEkwEwYHKoZIzj0CAQYIKoZIzj0DAQEDMgAEsG1udpABv3rQfpH5DXyfRhUK92Te858CV5Z8eFxcSNcbkc4mktgxw9JVamL605IT';
        const p192Raw = Buffer.from(p192Uncompressed, 'base64');
        const x192 = p192Raw.subarray(p192Raw.length - 48, p192Raw.length - 24);
        const yLast = p192Raw[p192Raw.length - 1] ?? 0;
        const p192Compressed = Buffer.concat([
            Buffer.from('3031301306072a8648ce3d020106082a8648ce3d030101031a00', 'hex'),
            Buffer.from([(yLast & 1) === 1 ? 0x03 : 0x02]),
            x192,
        ]).toString('base64');

        const uKey = parseMeasurementPublicKey(spkiJSON(p192Uncompressed), 'spki-der');
        const cKey = parseMeasurementPublicKey(spkiJSON(p192Compressed), 'spki-der');
        expect(uKey.algorithm).toBe('ECDSA-secp192r1');
        expect(uKey.encodings).toEqual(['SubjectPublicKeyInfo', 'DER', 'base64']);
        expect(uKey.canonicalId).toBe(uKey.id);
        expect(cKey.canonicalId).toBe(uKey.canonicalId);
        expect(cKey.value).toBe(uKey.value);
        expect(cKey.id).not.toBe(uKey.id);

        const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 })
            .publicKey.export({ format: 'der', type: 'spki' })
            .toString('base64');
        expect(() => parseMeasurementPublicKey(spkiJSON(rsa), 'spki-der')).toThrow(MeasurementKeyError);
    });

    test('binds station-meter, charging-station signers, signatureMethods and X.509 certificate chains deterministically', () => {
        const meterCertKey =
            'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEg6ro/u9xb4/gjYr7/C2UYyJGq41tJLNNZwBkRF4dNJYioh6GCHFgl7N8kRkTalPircRJ53dn2G94kUnDzaLN3w==';
        const leafCert =
            'MIIBNDCBu6ADAgECAgMBwv0wCgYIKoZIzj0EAwMwFDESMBAGA1UEAwwJQXV0aG9yaXR5MB4XDTI2MTEwMjAwMDAwMFoXDTMxMTEwMzAwMDAwMFowEjEQMA4GA1UEAwwHbWV0ZXItMTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABIOq6P7vcW+P4I2K+/wtlGMiRquNbSSzTWcAZEReHTSWIqIehghxYJezfJEZE2pT4q3ESed3Z9hveJFJw82izd8wCgYIKoZIzj0EAwMDaAAwZQIwRayE1ArFO1XjIkXbGlWt8XoZFm4yeE1djLDxMJ+qWyf6pnjCgj16uSLpmFkh8FV1AjEA4qhgtAWHB8bsZ+mSKEYKcvNqbrV6CBUzV9B/BXYEKwAQblblmmk/gO3CG44Eknp+';
        const caCert =
            'MIIBaTCB76ADAgECAgMHif8wCgYIKoZIzj0EAwMwFDESMBAGA1UEAwwJQXV0aG9yaXR5MB4XDTI2MTEwMjAwMDAwMFoXDTMxMTEwMzAwMDAwMFowFDESMBAGA1UEAwwJQXV0aG9yaXR5MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAErUe8U7o8VAfguQLI6SKb4yM9ZsFI6nfgpaUh3EiCUuPnYO0nxiSGWNey5yPycxHC78fPauLIh9MXwtlv3aJFg/a9DCO326dHEOLgX2RiMn/ckygkR/3sti3Jp8ZvRnBpoxMwETAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMDA2kAMGYCMQCN+WzAHTqV5iSkLydyxBlsn0hruh2VY7gfsdeFj57d5oLIrOkAolBvD9qJsKAtpqoCMQDYMQYa7Bb/DKFyNgrQFFOghaXJGBqoL0Ek5gQfYFWlx1B+6hsvL1rYkmeYGzYDHDk=';
        const otherCACert =
            'MIHrMIGeoAMCAQICAwS0dzAFBgMrZXAwFDESMBAGA1UEAwwJQXV0aG9yaXR5MB4XDTI2MTEwMjAwMDAwMDBaFw0zMTExMDMwMDAwMDBaMBQxEjAQBgNVBAMMCUF1dGhvcml0eTAqMAUGAytlcAMhADG8Xl1ZodEjKL7DmtfVBpdMG6K78AoR7T+QbO+2hmtboxMwETAPBgNVHRMBAf8EBTADAQH/MAUGAytlcANBACJI8Jk7Eyyl7+38BHL5o90thYSI/97Db9wItJ4WdpNDUk/b31tyAPFY/yBjbr9AOCsar/JyXe6HzHIepB3mBQI=';

        const bp256 =
            'MFowFAYHKoZIzj0CAQYJKyQDAwIIAQEHA0IABDV9AFOLcLqADE3SsPvVE2d3jAkO6jKlCi3A76DSP4aqBFNaRN+89/4Pz9ZkXJhX9Gpw4YwsI7Hb5qrD/ks+kvQ=';
        const edCose = CoseKey.fromOkpPrivateKey(CoseCurves.Ed25519, new Uint8Array(32).fill(0x33)).publicKey();
        const edSPKI = Buffer.concat([
            Buffer.from('302a300506032b6570032100', 'hex'),
            Buffer.from(edCose.x ?? new Uint8Array(0)),
        ]).toString('base64');

        const changed = clone(proof) as JSONObject;
        const operators = (changed['roamingNetwork'] as JSONObject)['chargingStationOperators'] as JSONObject[];
        const pools = (operators[0]?.['chargingPools'] ?? []) as JSONObject[];
        const stationsObj = pools[0]?.['chargingStations'] as JSONObject;
        const leaves = stationsObj['@leaves'] as JSONObject[];
        const station = leaves[0]?.['@entity'] as JSONObject;
        const evse = (station['EVSEs'] as JSONObject[])[0] as JSONObject;
        const evseMeter = evse['energyMeter'] as JSONObject;

        evseMeter['signatureMethods'] = ['OCMF'];
        evseMeter['publicKeys'] = [
            {
                '@id': toHex(hash('sha256', Uint8Array.from(Buffer.from(meterCertKey, 'base64')))),
                key: meterCertKey,
                certificateChain: [leafCert, caCert],
            },
        ];
        station['serialNumber'] = 'STATION-WB-2026-09';
        station['signatureMethods'] = ['EDL40', 'OCMF'];
        station['publicKeys'] = [
            {
                '@id': toHex(hash('sha256', Uint8Array.from(Buffer.from(edSPKI, 'base64')))),
                key: edSPKI,
            },
        ];
        station['energyMeters'] = [
            {
                '@id': 'DE*POI*SM1',
                serialNumber: 'STATION-GRID-METER-01',
                signatureMethods: ['EDL40'],
                publicKeys: [
                    {
                        '@id': toHex(hash('sha256', Uint8Array.from(Buffer.from(bp256, 'base64')))),
                        key: bp256,
                    },
                ],
                created: '2026-01-01T00:00:00.000Z',
                lastChange: '2026-01-01T00:00:00.000Z',
            },
        ];

        const reattested = reattest(changed);
        // Evaluation time once leafCert (notBefore 2026-11-02T00:00:00Z) is active, still within statement validity
        const validCertContext = TrustContext.create(anchor, statement, {
            trustedIdentityKeyIds: anchor.keys,
            at: '2026-11-02T00:05:00.000Z',
        });
        // Extend attestations to cover 2026-11-02T00:05:00Z
        for (const att of reattested['attestations'] as JSONObject[]) {
            att['signedAt'] = '2026-11-02T00:00:00.000Z';
            att['validUntil'] = '2026-11-02T01:00:00.000Z';
        }
        reattest(reattested);

        const chainBound = verifyMeterKey(validCertContext, reattested, { ...request, signatureMethod: 'ocmf' });
        expect(chainBound.certificateTrust).toBe('chain-verified');
        expect(chainBound.signatureMethod).toBe('OCMF');

        const history = {
            '@context': HISTORICAL_METER_EVIDENCE_CONTEXT,
            EVSEId: request.evseId,
            versions: [{ chargingStationProof: reattested }],
        };
        const at = validCertContext.evaluatedAt;
        const historical = { ...request, measurementTimes: [at], requireCertificateChain: true };
        const noPins = { trustedCertificates: [], allowEmptyTrustedCertificates: true };
        expect(verifyMeterKey(validCertContext, reattested, { ...request, ...noPins }).certificateTrust).toBe('chain-verified');
        expect(
            verifyHistoricalMeterEvidence(validCertContext, history, { ...historical, ...noPins }).bindings[0]?.certificateTrust,
        ).toBe('chain-verified');
        expect(() => verifyMeterKey(validCertContext, reattested, { ...request, trustedCertificates: [] })).toThrow(
            /must not be empty/,
        );
        expect(() =>
            verifyMeterKey(validCertContext, reattested, {
                ...request,
                ...noPins,
                trustedCertificates: [otherCACert],
            }),
        ).toThrow(/caller-trusted CA/);
        expect(chainBound.key.certificateThumbprints).toHaveLength(2);
        for (const keyId of chainBound.key.certificateThumbprints) {
            const verify = (invalidFrom: number): ReturnType<typeof verifyHistoricalMeterEvidence> =>
                verifyHistoricalMeterEvidence(validCertContext, history, historical, { revocations: [{ keyId, invalidFrom }] });
            expect(verify(at + 1).bindings).toHaveLength(1);
            expect(check(() => verify(at))).toMatchObject({ reasonCode: 'METER_KEY_REVOKED' });
        }

        // A 1-certificate leaf-only chain without trustedCertificates is refused as untrusted-certificate (14.1),
        // while supplying the issuing CA in trustedCertificates succeeds as ca-anchored.
        const leafOnlyProof = clone(reattested);
        const leafOnlyOps = (leafOnlyProof['roamingNetwork'] as JSONObject)['chargingStationOperators'] as JSONObject[];
        const leafOnlyLeaves = ((leafOnlyOps[0]?.['chargingPools'] as JSONObject[])[0]?.['chargingStations'] as JSONObject)[
            '@leaves'
        ] as JSONObject[];
        const leafOnlyMeter = (((leafOnlyLeaves[0]?.['@entity'] as JSONObject)['EVSEs'] as JSONObject[])[0] as JSONObject)[
            'energyMeter'
        ] as JSONObject;
        ((leafOnlyMeter['publicKeys'] as JSONObject[])[0] as JSONObject)['certificateChain'] = [leafCert];
        reattest(leafOnlyProof);
        expect(() => verifyMeterKey(validCertContext, leafOnlyProof, { ...request, ...noPins })).toThrow(
            /no issuing CA certificate/,
        );

        expect(() =>
            verifyMeterKey(validCertContext, leafOnlyProof, {
                ...request,
                signatureMethod: 'OCMF',
            }),
        ).toThrow(/no issuing CA certificate/);

        const leafOnlyAnchored = verifyMeterKey(validCertContext, leafOnlyProof, {
            ...request,
            signatureMethod: 'OCMF',
            trustedCertificates: [caCert],
        });
        expect(leafOnlyAnchored.certificateTrust).toBe('ca-anchored');

        const caBound = verifyMeterKey(validCertContext, reattested, {
            ...request,
            signatureMethod: 'OCMF',
            trustedCertificates: [caCert],
        });
        expect(caBound.certificateTrust).toBe('ca-anchored');

        expect(() =>
            verifyMeterKey(validCertContext, reattested, {
                ...request,
                trustedCertificates: [otherCACert],
            }),
        ).toThrow(MeasurementKeyError);

        expect(() =>
            verifyMeterKey(validCertContext, reattested, {
                ...request,
                signatureMethod: 'EDL40',
            }),
        ).toThrow(MeasurementKeyError);

        // No implicit fallback from evse-meter to station-meter
        expect(() =>
            verifyMeterKey(validCertContext, reattested, {
                ...request,
                meterSerialNumber: 'STATION-GRID-METER-01',
            }),
        ).toThrow(/identity/);

        for (const serial of ['', 'STATION-GRID-METER-01']) {
            const result = check(() =>
                verifyMeterKey(validCertContext, reattested, {
                    ...request,
                    meterSource: 'station-meter',
                    meterSerialNumber: serial,
                    meterId: 'DE*POI*SM9999',
                }),
            );
            expect(result).toMatchObject({ ok: false, reasonCode: 'METER_IDENTITY_MISMATCH' });
        }

        const stationMeterBound = verifyMeterKey(validCertContext, reattested, {
            ...request,
            meterSerialNumber: 'STATION-GRID-METER-01',
            meterSource: 'station-meter',
            signatureMethod: 'edl40',
        });
        expect(stationMeterBound.meterId).toBe('DE*POI*SM1');
        expect(stationMeterBound.meterSource).toBe('station-meter');
        expect(stationMeterBound.signatureMethod).toBe('EDL40');
        expect(stationMeterBound.key.algorithm).toBe('ECDSA-brainpoolP256r1');

        const stationSignerBound = verifyMeterKey(validCertContext, reattested, {
            ...request,
            meterSerialNumber: 'STATION-WB-2026-09',
            meterSource: 'charging-station',
            signatureMethod: 'EDL40',
        });
        expect(stationSignerBound.meterId).toBe('DE*POI*S1');
        expect(stationSignerBound.meterSource).toBe('charging-station');
        expect(stationSignerBound.key.algorithm).toBe('EdDSA-Ed25519');
    });
});

test('keeps certificate-chain requirements independent of the empty-pin option', () => {
    const options = { ...request, trustedCertificates: [], allowEmptyTrustedCertificates: true };
    expect(verifyMeterKey(context, proof, options).certificateTrust).toBe('none');
    expect(() => verifyMeterKey(context, proof, { ...options, requireCertificateChain: true })).toThrow();
    expect(() => verifyMeterKey(context, proof, { ...options, allowEmptyTrustedCertificates: false })).toThrow();
});
