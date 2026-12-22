import { createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, expect, test } from 'vitest';
import { CoseCurves, CoseKey } from '@vanaheimr/cose';
import {
    check,
    KeyStatement,
    MeasurementKeyError,
    parseJSON,
    parseTrustedWitnesses,
    POIError,
    TrustAnchor,
    TrustContext,
    toBase64,
    toHex,
    VerificationTrace,
    verifyHistoricalMeterEvidence,
    type JSONObject,
    type VerificationStep,
} from '../src/index.ts';

const read = (file: string): string => readFileSync(new URL('./vectors/' + file, import.meta.url), 'utf8');
const session = parseJSON(read('history-session.json')) as JSONObject;
const poi = session['poiEvidence'] as JSONObject;
const bootstrap = poi['bootstrap'] as JSONObject;
const anchor = TrustAnchor.parse(bootstrap['trustAnchor'] as string);
const statement = KeyStatement.parse((bootstrap['keyStatement'] as JSONObject)['keyStatement']);
const at = Date.parse('2026-11-01T00:16:21Z');
const context = TrustContext.create(anchor, statement, { at, trustedIdentityKeyIds: anchor.keys });
const evidence = poi['historicalEvidence'] ?? null;
const policy = { witnesses: parseTrustedWitnesses(parseJSON(read('history-witnesses.json'))), requiredWitnesses: 1 };
const request = {
    evseId: 'DE*POI*E1*1',
    meterSerialNumber: 'CHARGY-POI-METER-001',
    keyFormat: 'spki-der' as const,
    measurementTimes: [Date.parse('2026-06-01T10:00:00Z'), Date.parse('2026-06-01T10:30:00Z')],
};

function flatten(steps: readonly VerificationStep[]): VerificationStep[] {
    return steps.flatMap(step => [step, ...flatten(step.children ?? [])]);
}

describe('Structured verification diagnostics', () => {
    test('preserves legacy codes and messages and never infers a reason from a message', () => {
        const error = new MeasurementKeyError('identity-mismatch', 'A text chosen by the caller');
        expect(error.code).toBe('identity-mismatch');
        expect(error.reasonCode).toBe('METER_IDENTITY_MISMATCH');
        const wrapped = new POIError('A wrapper', { cause: error });
        expect(wrapped.reasonCode).toBe(error.reasonCode);
        expect(new POIError('A wrapper').reasonCode).toBe('INVALID_DATA');
        expect(
            check(() => {
                throw error;
            }),
        ).toEqual({ ok: false, error: error.message, reasonCode: error.reasonCode });
        expect(check(() => parseJSON('{'))).toMatchObject({ ok: false, reasonCode: 'INVALID_JSON' });
        expect(() =>
            check(() => {
                throw new TypeError('unexpected');
            }),
        ).toThrow(TypeError);
    });

    test('explains a denied local quorum and distinguishes statement expiry', () => {
        const trace = new VerificationTrace();
        const denied = check(() => TrustContext.create(anchor, statement, { at, trustedIdentityKeyIds: [] }, trace));
        expect(denied).toMatchObject({ ok: false, reasonCode: 'TRUST_QUORUM_NOT_REACHED' });
        expect(trace.steps[0]).toMatchObject({ id: 'trust.evaluate', result: 'invalid', reasonCode: 'TRUST_QUORUM_NOT_REACHED' });
        expect(trace.steps[0]?.children?.at(-1)).toMatchObject({
            id: 'trust.quorum',
            counted: 0,
            required: context.requiredConsensus,
        });
        const expired = TrustContext.evaluate(anchor, statement, {
            at: statement.validUntil + 1,
            trustedIdentityKeyIds: anchor.keys,
        });
        expect(expired.reasonCode).toBe('KEY_STATEMENT_EXPIRED');
    });

    test('names a signature by a key not valid when it signed by the time, not as counted', () => {
        // An identity key valid only from after the statement was signed: its signature verifies, but counts for nothing.
        const privateKey = createPrivateKey({
            key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32, 31)]),
            format: 'der',
            type: 'pkcs8',
        });
        const coseKey = CoseKey.fromOkpPublicKey(
            CoseCurves.Ed25519,
            createPublicKey(privateKey).export({ format: 'der', type: 'spki' }).subarray(-32),
        );
        const id = toHex(coseKey.thumbprint());
        const value: JSONObject = {
            roamingNetworkId: 'QA',
            roamingNetworkOperatorId: 'OCC',
            minConsensus: 1,
            identityKeys: [
                { '@id': id, key: toBase64(coseKey.toBytes()), notBefore: '2026-11-02T00:00:00.000Z', holder: 'AlphaOrg' },
            ],
            signedAt: '2026-11-01T12:00:00.000Z',
            validUntil: '2027-11-01T12:00:00.000Z',
            signatures: [{ algorithm: 'Ed25519', keyId: id, value: 'placeholder' }],
        };
        const signed = KeyStatement.parse({
            ...value,
            signatures: [
                {
                    algorithm: 'Ed25519',
                    keyId: id,
                    value: sign(null, KeyStatement.parse(value).signingBytes('Ed25519', id), privateKey).toString('base64'),
                },
            ],
        });
        const late = TrustAnchor.create('QA', ['https://alphaorg.example/RNs/QA'], [[id]], 1);
        const trace = new VerificationTrace();
        check(() =>
            TrustContext.create(late, signed, { at: Date.parse('2026-11-03T00:00:00.000Z'), trustedIdentityKeyIds: [id] }, trace),
        );
        const signature = flatten(trace.steps).find(step => step.id === 'trust.signature');
        expect(signature).toMatchObject({ result: 'valid', keyId: id, disposition: 'time' });
    });

    test('tracing is deterministic, independent, immutable and does not change the result', () => {
        const first = new VerificationTrace();
        const second = new VerificationTrace();
        const result = verifyHistoricalMeterEvidence(context, evidence, request, policy, first);
        expect(second.steps).toEqual([]);
        expect(result).toEqual(verifyHistoricalMeterEvidence(context, evidence, request, policy));
        verifyHistoricalMeterEvidence(context, evidence, request, policy, second);
        expect(JSON.stringify(first)).toBe(JSON.stringify(second));
        expect(first.toJSON().version).toBe(1);
        expect(Object.isFrozen(first.steps)).toBe(true);
        const steps = flatten(first.steps);
        expect(steps.every(step => Object.isFrozen(step) && (!step.children || Object.isFrozen(step.children)))).toBe(true);
        expect(steps.filter(s => s.id === 'meter.selection').map(s => s.evaluatedAt)).toEqual(request.measurementTimes);
        expect(steps).toEqual(
            expect.arrayContaining([
                expect.objectContaining({ id: 'station.quorum', result: 'valid' }),
                expect.objectContaining({ id: 'checkpoint.witnesses', counted: 1, required: 1 }),
                expect.objectContaining({ id: 'checkpoint.inclusion', checkpointId: result.versions[0]?.checkpointId }),
                expect.objectContaining({ id: 'meter.independent-time', result: 'not-proven' }),
                expect.objectContaining({ id: 'meter.latest-version', result: 'not-proven' }),
            ]),
        );
        expect(JSON.stringify(first)).not.toContain(request.meterSerialNumber);
        expect(JSON.stringify(first)).not.toContain(result.bindings[0]?.key.value);
    });

    test('keeps ignored signatures, revocations and failed quorum decisions after refusal', () => {
        const trace = new VerificationTrace();
        const refused = check(() => verifyHistoricalMeterEvidence(context, evidence, request, { requiredWitnesses: 1 }, trace));
        expect(refused).toMatchObject({ ok: false, reasonCode: 'WITNESS_QUORUM_NOT_REACHED' });
        const before = trace.steps;
        expect(flatten(before)).toEqual(
            expect.arrayContaining([
                expect.objectContaining({ id: 'checkpoint.signature', result: 'ignored', disposition: 'unauthorized' }),
                expect.objectContaining({ id: 'checkpoint.witnesses', counted: 0, required: 1, result: 'invalid' }),
            ]),
        );
        const keyId = verifyHistoricalMeterEvidence(context, evidence, request).bindings[0]?.key.id;
        if (keyId === undefined) throw new Error('Missing fixture key');
        const revoked = check(() =>
            verifyHistoricalMeterEvidence(
                context,
                evidence,
                request,
                {
                    revocations: [{ keyId, invalidFrom: 0 }],
                },
                trace,
            ),
        );
        expect(revoked).toMatchObject({ ok: false, reasonCode: 'METER_KEY_REVOKED' });
        expect(before).toHaveLength(1);
        expect(trace.steps).toHaveLength(2);
        expect(trace.steps[1]).toMatchObject({ id: 'meter.history', result: 'invalid', reasonCode: 'METER_KEY_REVOKED' });
        expect(JSON.stringify(trace)).not.toContain('coverage at');
    });
});
