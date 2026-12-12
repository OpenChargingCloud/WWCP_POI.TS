import { readFileSync } from 'node:fs';
import { describe, expect, test, vi } from 'vitest';
import { check, VerificationTrace, parseJSON, isObject, TrustAnchor, TrustContext, KeyStatement, verifyHistoricalMeterEvidence, parseTrustedWitnesses, HistoricalTrustContext } from '../src/index.ts';
import type { Checked, JSONObject, HistoricalMeterVerification } from '../src/index.ts';
const input = parseJSON(readFileSync(new URL('./vectors/history-session.json', import.meta.url),'utf8')) as JSONObject;
const poi = input['poiEvidence'] as JSONObject;
const bootstrap = poi['bootstrap'] as JSONObject;
const anchor = TrustAnchor.parse(bootstrap['trustAnchor'] as string);
const operator = bootstrap['keyStatement'] as JSONObject;
const context = TrustContext.create(anchor, KeyStatement.parse(operator['keyStatement']), { trustedIdentityKeyIds: anchor.keys, at: '2026-11-01T00:16:21.000Z' });
const evidence = poi['historicalEvidence'] ?? null;
const request = { evseId: 'DE*POI*E1*1', meterSerialNumber: 'CHARGY-POI-METER-001',
    measurementTimes: [Date.parse('2026-06-01T10:00:00.000Z'),Date.parse('2026-06-01T10:30:00.000Z')], keyFormat: 'spki-der' as const };
const witnesses = parseTrustedWitnesses(parseJSON(readFileSync(new URL('./vectors/history-witnesses.json',import.meta.url),'utf8')));
const copy = (): JSONObject => parseJSON(readFileSync(new URL('./vectors/history-session.json',import.meta.url),'utf8')) as JSONObject;
describe('Historical meter evidence under current local authority', () => {

    test.each([[], [NaN], [Infinity], [context.evaluatedAt + 1]].map(measurementTimes => ({ measurementTimes })))(
        'rejects missing or invalid signed times $measurementTimes', ({ measurementTimes }) => {
            expect(check(() => verifyHistoricalMeterEvidence(context, evidence, { ...request, measurementTimes })))
                .toMatchObject({ ok: false, reasonCode: 'INVALID_TIME' });
        });

    test('refuses a non-finite local compromise time before selecting a candidate', () => {
        expect(check(() => verifyHistoricalMeterEvidence(context, evidence, request, {
            revocations: [{ keyId: 'unrelated', invalidFrom: NaN }],
        }))).toMatchObject({ ok: false, reasonCode: 'INVALID_POLICY' });
    });

    test('requires a nonempty history and the checkpoint named in the inclusion proof', () => {
        const history = (copy()['poiEvidence'] as JSONObject)['historicalEvidence'] as JSONObject;
        expect(check(() => verifyHistoricalMeterEvidence(context, { ...history, versions: [] }, request)))
            .toMatchObject({ ok: false, reasonCode: 'METER_COVERAGE_MISSING' });
        const version = (history['versions'] as JSONObject[])[0];
        if (version === undefined) throw new Error('Missing fixture version');
        delete version['checkpoints'];
        expect(check(() => verifyHistoricalMeterEvidence(context, history, request)))
            .toMatchObject({ ok: false, reasonCode: 'CHECKPOINT_MISSING' });
    });

    test('a signing key compromise applies at the exact attestation timestamp', () => {
        const history = (copy()['poiEvidence'] as JSONObject)['historicalEvidence'] as JSONObject;
        const proof = (history['versions'] as JSONObject[])[0]?.['chargingStationProof'] as JSONObject;
        const signer = (proof['attestations'] as JSONObject[])[0];
        if (signer === undefined) throw new Error('Missing fixture attestation');
        const keyId = signer['keyId'] as string;
        const signedAt = Date.parse(signer['signedAt'] as string);
        const run = (invalidFrom: number): Checked<HistoricalMeterVerification> => check(() => verifyHistoricalMeterEvidence(context, history, request, {
            revocations: [{ keyId, invalidFrom }],
        }));
        expect(run(signedAt + 1).ok).toBe(true);
        expect(run(signedAt)).toMatchObject({ ok: false, reasonCode: 'KEY_REVOKED' });
    });

    test('a compromise at the second reading preserves the first selection in the refusal trace', () => {
        const keyId = verifyHistoricalMeterEvidence(context, evidence, request).bindings[0]?.key.canonicalId;
        if (keyId === undefined) throw new Error('Missing fixture key');
        const second = Date.parse('2026-06-01T10:30:00Z');
        const run = (invalidFrom: number, trace?: VerificationTrace): Checked<HistoricalMeterVerification> => check(() =>
            verifyHistoricalMeterEvidence(context, evidence, request, { revocations: [{ keyId, invalidFrom }] }, trace));
        expect(run(second + 1).ok).toBe(true);
        const trace = new VerificationTrace();
        expect(run(second, trace)).toMatchObject({ ok: false, reasonCode: 'METER_KEY_REVOKED' });
        const steps = trace.steps[0]?.children ?? [];
        expect(steps.filter(s => s.id === 'meter.selection').map(s => s.evaluatedAt)).toEqual([request.measurementTimes[0]]);
        expect(steps.at(-1)).toMatchObject({ id: 'meter.candidate', evaluatedAt: second, reasonCode: 'METER_KEY_REVOKED' });
    });

    test.each(['witness', 'roamingNetworkOperator'])('discounts a revoked checkpoint signer of role %s', role => {
        const history = (copy()['poiEvidence'] as JSONObject)['historicalEvidence'] as JSONObject;
        const entries = (history['versions'] as JSONObject[])[0]?.['checkpoints'] as JSONObject[];
        const checkpoint = entries[0]?.['checkpoint'] as JSONObject;
        const signature = (checkpoint['signatures'] as JSONObject[]).find(item => item['role'] === role);
        if (signature === undefined) throw new Error('Missing fixture signature');
        const trace = new VerificationTrace();
        const result = check(() => verifyHistoricalMeterEvidence(context, history, request, {
            witnesses, requiredWitnesses: 1,
            revocations: [{ keyId: signature['keyId'] as string, invalidFrom: Date.parse(signature['signedAt'] as string) }],
        }, trace));
        expect(result).toMatchObject({ ok: false, reasonCode: role === 'witness'
            ? 'WITNESS_QUORUM_NOT_REACHED' : 'CHECKPOINT_QUORUM_NOT_REACHED' });
        const checkpointStep = trace.steps[0]?.children?.find(step => step.id === 'checkpoint.verify');
        expect(checkpointStep?.children).toContainEqual(expect.objectContaining({
            id: 'checkpoint.signature', keyId: signature['keyId'] as string, disposition: 'revoked',
        }));
    });

    test('expired historical statements/certificates still verify at their own times; later checkpoints use their own authority', () => {
        const result = verifyHistoricalMeterEvidence(context,evidence,request);
        expect(result.bindings).toHaveLength(2);
        expect(result.bindings[0]?.evidence.association).toBe('historical-attestation');
        expect(result.bindings[0]?.evidence.attestationValidUntil).toBeLessThan(context.evaluatedAt);
        expect(result.bindings[0]?.evidence.verifiedAt).toBe(context.evaluatedAt);
        expect(result.versions[0]?.publication).toBe('rno-checkpoint');
        expect(result.independentTime).toBe('not-proven');
        expect(Object.isFrozen(result.versions[0]?.witnessedBy)).toBe(true);
        expect(result.checkpointPolicy).toEqual({ required: false, requiredWitnesses: 0, satisfied: true });
    });
    test('witnesses require an explicit external policy; witness signatures in the bundle do not authorize themselves', () => {
        expect(() => verifyHistoricalMeterEvidence(context,evidence,request,{requiredWitnesses:1})).toThrow(/quorum/);
        const verified = verifyHistoricalMeterEvidence(context, evidence, request, { witnesses, requiredWitnesses: 1 });
        expect(verified.versions[0]?.publication).toBe('witnessed-checkpoint');
        expect(verified.checkpointPolicy).toEqual({ required: true, requiredWitnesses: 1, satisfied: true });
    });
    test('missing inclusion stays pending, required inclusion fails, and malformed supplied inclusion cannot be ignored', () => {
        const changed=copy(); const item=((changed['poiEvidence'] as JSONObject)['historicalEvidence'] as JSONObject);
        const version=(item['versions'] as JSONObject[])[0]; if(version===undefined) throw new Error('Missing version');
        delete version['commitProof']; delete version['checkpoints'];
        expect(verifyHistoricalMeterEvidence(context,item,request).versions[0]?.publication).toBe('missing');
        expect(() => verifyHistoricalMeterEvidence(context,item,request,{requirePublication:true})).toThrow(/missing/);
        const original=copy();const originalEvidence=(original['poiEvidence'] as JSONObject)['historicalEvidence'] as JSONObject;
        const proof=((originalEvidence['versions'] as JSONObject[])[0]?.['commitProof']) as JSONObject;
        (proof['leaf'] as JSONObject)['commitId']='ff'.repeat(32);
        expect(() => verifyHistoricalMeterEvidence(context,originalEvidence,request)).toThrow();
    });
    test('wrong EVSE, wrong time, insufficient local trust and compromise do not establish historical association', () => {
        expect(() => verifyHistoricalMeterEvidence(context,evidence,{...request,evseId:'FOREIGN'})).toThrow();
        expect(() => verifyHistoricalMeterEvidence(context,evidence,{...request,measurementTimes:[Date.parse('2026-06-02T00:00:00Z')]})).toThrow(/coverage/);
        expect(() => TrustContext.create(anchor,KeyStatement.parse(operator['keyStatement']),{trustedIdentityKeyIds:[],at:context.evaluatedAt})).toThrow();
        const result=verifyHistoricalMeterEvidence(context,evidence,request);
        expect(() => verifyHistoricalMeterEvidence(context,evidence,request,{revocations:[{keyId:result.bindings[0]?.key.id??'',invalidFrom:0}]})).toThrow(/coverage/);
        expect(verifyHistoricalMeterEvidence(context,evidence,request,{revocations:[{keyId:result.bindings[0]?.key.id??'',invalidFrom:Date.parse('2026-07-01T00:00:00Z')}]}).bindings).toHaveLength(2);
    });
    test('the immutable historical observation preserves its actual statement digest and finite exact coverage', () => {
        const result=verifyHistoricalMeterEvidence(context,evidence,request);
        expect(result.bindings[0]?.evidence.historicalStatementDigest).not.toBe(context.keyStatementDigest);
        expect(Object.isFrozen(result.bindings[0]?.evidence.measurementTimes)).toBe(true);
        expect(() => verifyHistoricalMeterEvidence(context,evidence,{...request,measurementTimes:[NaN]})).toThrow();
        expect(isObject(evidence)).toBe(true);
    });
});


test('historical permission remains offline-capable when the saved reference statement has expired today',()=>{
    if(!isObject(evidence)) throw new Error('Missing historical evidence');
    const version=(evidence['versions'] as JSONObject[])[0];
    const oldOperator=(version?.['chargingStationProof'] as JSONObject)['roamingNetwork'] as JSONObject;
    const oldStatement=KeyStatement.parse((oldOperator['operator'] as JSONObject)['keyStatement']);
    expect(oldStatement.validUntil).toBeLessThan(context.evaluatedAt);
    const permission=HistoricalTrustContext.create(anchor,oldStatement,{trustedIdentityKeyIds:anchor.keys,clock:()=>context.evaluatedAt});
    expect(verifyHistoricalMeterEvidence(permission,evidence,request).bindings).toHaveLength(2);
    expect(permission.validUntil).toBe(context.evaluatedAt+60000);
    expect(()=>HistoricalTrustContext.create(anchor,oldStatement,{trustedIdentityKeyIds:[],now:context.evaluatedAt})).toThrow();
});

describe('Historical operation deadline', () => {
    const statement = KeyStatement.parse(operator['keyStatement']);
    const start = context.evaluatedAt;

    test('checks the half-open operation interval independently of signed measurement times', () => {
        let now = start;
        const permission = HistoricalTrustContext.create(anchor, statement, {
            trustedIdentityKeyIds: anchor.keys, clock: () => now,
        });
        const verify = (): ReturnType<typeof verifyHistoricalMeterEvidence> => verifyHistoricalMeterEvidence(permission, evidence, request);
        now = start + 59999;
        expect(verify().checkedAt).toBe(start);
        now++;
        expect(verify).toThrow(/operation deadline/);
        expect(() => permission.authorityAt(start)).toThrow(/operation deadline/);
        now++;
        expect(verify).toThrow(/operation deadline/);
    });

    test('an explicit evaluation timestamp does not freeze the default operation clock', () => {
        const clock = vi.spyOn(Date, 'now').mockReturnValue(start);
        try {
            const stale = HistoricalTrustContext.create(anchor, statement, {
                trustedIdentityKeyIds: anchor.keys, now: start,
            });
            clock.mockReturnValue(start + 60001);
            expect(() => verifyHistoricalMeterEvidence(stale, evidence, request)).toThrow(/operation deadline/);
        }
        finally {
            clock.mockRestore();
        }
    });

    test('applies the same deadline to authority lineages and refuses invalid clock readings', () => {
        let now = start;
        const lineage = HistoricalTrustContext.fromVerifiedAuthorities(context, [
            { context, from: 0, until: Number.POSITIVE_INFINITY },
        ], start, () => now);
        expect(lineage.authorityAt(start)).toBe(context);
        for (now of [start - 1, NaN, Infinity, start + 60000])
            expect(() => lineage.authorityAt(start)).toThrow(/operation deadline/);
    });
});
