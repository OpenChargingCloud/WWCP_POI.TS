import { readFileSync } from 'node:fs';
import { Checkpoint, verifyAuthorizedCheckpoint } from '../src/index.ts';
import { describe, expect, test, vi } from 'vitest';
import {
    check,
    VerificationTrace,
    parseJSON,
    isObject,
    TrustAnchor,
    TrustContext,
    KeyStatement,
    parseHistoricalMeterEvidence,
    verifyHistoricalMeterEvidence,
    parseTrustedWitnesses,
    HistoricalTrustContext,
} from '../src/index.ts';
import type { Checked, JSONObject, HistoricalMeterPolicy, HistoricalMeterVerification } from '../src/index.ts';
const input = parseJSON(readFileSync(new URL('./vectors/history-session.json', import.meta.url), 'utf8')) as JSONObject;
const poi = input['poiEvidence'] as JSONObject;
const bootstrap = poi['bootstrap'] as JSONObject;
const anchor = TrustAnchor.parse(bootstrap['trustAnchor'] as string);
const operator = bootstrap['keyStatement'] as JSONObject;
const context = TrustContext.create(anchor, KeyStatement.parse(operator['keyStatement']), {
    trustedIdentityKeyIds: anchor.keys,
    at: '2026-11-01T00:16:21.000Z',
});
const evidence = poi['historicalEvidence'] ?? null;
const request = {
    evseId: 'DE*POI*E1*1',
    meterSerialNumber: 'CHARGY-POI-METER-001',
    measurementTimes: [Date.parse('2026-06-01T10:00:00.000Z'), Date.parse('2026-06-01T10:30:00.000Z')],
    keyFormat: 'spki-der' as const,
};
const witnesses = parseTrustedWitnesses(
    parseJSON(readFileSync(new URL('./vectors/history-witnesses.json', import.meta.url), 'utf8')),
);
const copy = (): JSONObject =>
    parseJSON(readFileSync(new URL('./vectors/history-session.json', import.meta.url), 'utf8')) as JSONObject;
describe('Historical meter evidence under current local authority', () => {
    function checkpointEntry(): {
        checkpoint: JSONObject;
        signer: JSONObject;
        first: JSONObject;
        second: JSONObject;
        witness: JSONObject;
    } {
        const history = (copy()['poiEvidence'] as JSONObject)['historicalEvidence'] as JSONObject;
        const version = (history['versions'] as JSONObject[])[0];
        const entry = (version?.['checkpoints'] as JSONObject[])[0];
        if (!entry) throw new Error('Missing checkpoint fixture');
        const checkpoint = entry['checkpoint'] as JSONObject;
        const signatures = checkpoint['signatures'] as JSONObject[];
        const [first, second, witness] = signatures;
        if (!first || !second || !witness) throw new Error('Missing checkpoint signatures');
        return { checkpoint, signer: entry['operator'] as JSONObject, first, second, witness };
    }

    test('counts each checkpoint holder and witness once and traces ignored extra signatures', () => {
        const { checkpoint, signer, first, second, witness } = checkpointEntry();
        const trace = new VerificationTrace();
        const parsed = Checkpoint.parse({
            ...checkpoint,
            signatures: [
                first,
                second,
                witness,
                first,
                witness,
                { ...first, role: 'other' },
                { ...witness, signer: 'foreign' },
                { ...first, keyId: 'e'.repeat(64) },
            ],
        });
        const result = verifyAuthorizedCheckpoint(context, parsed, signer, { witnesses, requiredWitnesses: 1 }, trace);
        expect(result.signedBy).toHaveLength(2);
        expect(result.witnessedBy).toHaveLength(1);
        expect(trace.steps[0]?.children?.filter(s => s.id === 'checkpoint.signature').map(s => s.disposition)).toEqual([
            'counted',
            'counted',
            'counted',
            'duplicate',
            'duplicate',
            'role',
            'unauthorized',
            'unauthorized',
        ]);
    });

    test('excludes out-of-window, invalid and policy-rejected signatures from the checkpoint quorum', () => {
        const { checkpoint, signer, first, second, witness } = checkpointEntry();
        const created = Date.parse(checkpoint['createdAt'] as string);
        const cases: [JSONObject, string][] = [
            [{ signedAt: new Date(created - 1).toISOString() }, 'time'],
            [{ signedAt: new Date(context.evaluatedAt + 1).toISOString() }, 'time'],
            [{ value: second['value'] as string }, 'signature'],
            [{}, 'profile'],
        ];
        for (const [patch, disposition] of cases) {
            const trace = new VerificationTrace();
            const parsed = Checkpoint.parse({ ...checkpoint, signatures: [{ ...first, ...patch }, second, witness] });
            expect(
                check(() =>
                    verifyAuthorizedCheckpoint(
                        context,
                        parsed,
                        signer,
                        { witnesses },
                        trace,
                        signature => disposition !== 'profile' || signature.keyId !== first['keyId'],
                    ),
                ),
            ).toMatchObject({ reasonCode: 'CHECKPOINT_QUORUM_NOT_REACHED' });
            expect(trace.steps[0]?.children).toContainEqual(
                expect.objectContaining({
                    id: 'checkpoint.signature',
                    result: 'ignored',
                    keyId: first['keyId'] as string,
                    disposition,
                }),
            );
        }
    });

    test('checks witness key validity and algorithm constraints independently of the checkpoint holders', () => {
        const { checkpoint, signer, witness } = checkpointEntry();
        const parsed = Checkpoint.parse(checkpoint);
        const signedAt = Date.parse(witness['signedAt'] as string);
        const current = witnesses[0];
        if (!current) throw new Error('Missing trusted witness');
        for (const offset of [0, -1]) {
            const trusted = parseTrustedWitnesses([
                { witness: current.witness, key: { ...current.key.json, notAfter: new Date(signedAt + offset).toISOString() } },
            ]);
            const policy = { witnesses: trusted, requiredWitnesses: 1 };
            if (offset === 0)
                expect(verifyAuthorizedCheckpoint(context, parsed, signer, policy).witnessedBy).toEqual([current.witness]);
            const trace = new VerificationTrace();
            expect(
                check(() =>
                    verifyAuthorizedCheckpoint(
                        context,
                        parsed,
                        signer,
                        policy,
                        trace,
                        signature => offset !== 0 || signature.keyId !== current.key.id,
                    ),
                ),
            ).toMatchObject({ reasonCode: 'WITNESS_QUORUM_NOT_REACHED' });
            expect(trace.steps[0]?.children).toContainEqual(
                expect.objectContaining({
                    id: 'checkpoint.signature',
                    witnessId: current.witness,
                    disposition: offset === 0 ? 'profile' : 'time',
                }),
            );
        }
    });

    test('rejects unknown fields at all three historical envelope levels', () => {
        for (const level of ['envelope', 'version', 'checkpoint']) {
            const history = (copy()['poiEvidence'] as JSONObject)['historicalEvidence'] as JSONObject;
            const version = (history['versions'] as JSONObject[])[0];
            const entry = (version?.['checkpoints'] as JSONObject[])[0];
            if (!version || !entry) throw new Error('Missing fixture entry');
            const selected = level === 'envelope' ? history : level === 'version' ? version : entry;
            selected['callerPolicy'] = {};
            expect(check(() => verifyHistoricalMeterEvidence(context, history, request))).toMatchObject({
                ok: false,
                reasonCode: 'INVALID_DATA',
            });
        }
    });

    test('refuses a commit proof that is no object, also in a version no measurement is of', () => {
        const history = (copy()['poiEvidence'] as JSONObject)['historicalEvidence'] as JSONObject;
        const versions = history['versions'] as JSONObject[];
        const [first] = versions;
        if (!first) throw new Error('Missing version');
        // A further version of the same proof, which is not chosen where the first one is as good.
        const { commitProof, ...unproven } = first;
        expect(
            parseHistoricalMeterEvidence({ ...history, versions: [first, unproven] }).versions[1]?.commitProof,
        ).toBeUndefined();
        expect(parseHistoricalMeterEvidence({ ...history, versions: [first, first] }).versions[1]?.commitProof).toBe(commitProof);
        for (const none of ['a text', null, [], 1])
            expect(() =>
                parseHistoricalMeterEvidence({ ...history, versions: [first, { ...unproven, commitProof: none }] }),
            ).toThrow('The commit proof of a historical station version must be a JSON object!');
    });

    test('refuses malformed publication and witness requirements before historical selection', () => {
        for (const policy of [{ requiredWitnesses: null }, { requiredWitnesses: 0.5 }, { requirePublication: 'false' }]) {
            expect(
                check(() =>
                    verifyHistoricalMeterEvidence(context, evidence, request, policy as unknown as HistoricalMeterPolicy),
                ),
            ).toMatchObject({ ok: false, reasonCode: 'INVALID_POLICY' });
        }
    });

    test('selects exactly one historical authority in half-open intervals', () => {
        const now = context.evaluatedAt;
        const make = (offset: number): HistoricalTrustContext =>
            HistoricalTrustContext.fromVerifiedAuthorities(
                context,
                [
                    { context, from: now - 100, until: now - 50 },
                    { context, from: now - 50 + offset, until: now },
                ],
                now,
                () => now,
            );
        const timeline = make(0);
        for (const instant of [now - 100, now - 51, now - 50, now - 1]) expect(timeline.authorityAt(instant)).toBe(context);
        for (const instant of [now - 101, now])
            expect(check(() => timeline.authorityAt(instant))).toMatchObject({ reasonCode: 'AUTHORITY_LINEAGE_INVALID' });
    });

    test('rejects gaps and multiple matches at the historical lookup instant', () => {
        const now = context.evaluatedAt;
        for (const offset of [-1, 1]) {
            const history = HistoricalTrustContext.fromVerifiedAuthorities(
                context,
                [
                    { context, from: 0, until: now - 100 + offset },
                    { context, from: now - 100, until: now },
                ],
                now,
                () => now,
            );
            expect(check(() => history.authorityAt(now - 100 + Math.min(0, offset)))).toMatchObject({
                reasonCode: 'AUTHORITY_LINEAGE_INVALID',
            });
        }
    });

    test.each([[], [NaN], [Infinity], [context.evaluatedAt + 1]].map(measurementTimes => ({ measurementTimes })))(
        'rejects missing or invalid signed times $measurementTimes',
        ({ measurementTimes }) => {
            expect(check(() => verifyHistoricalMeterEvidence(context, evidence, { ...request, measurementTimes }))).toMatchObject(
                { ok: false, reasonCode: 'INVALID_TIME' },
            );
        },
    );

    test('refuses a non-finite local compromise time before selecting a candidate', () => {
        expect(
            check(() =>
                verifyHistoricalMeterEvidence(context, evidence, request, {
                    revocations: [{ keyId: 'unrelated', invalidFrom: NaN }],
                }),
            ),
        ).toMatchObject({ ok: false, reasonCode: 'INVALID_POLICY' });
    });

    test('requires a nonempty history and the checkpoint named in the inclusion proof', () => {
        const history = (copy()['poiEvidence'] as JSONObject)['historicalEvidence'] as JSONObject;
        expect(check(() => verifyHistoricalMeterEvidence(context, { ...history, versions: [] }, request))).toMatchObject({
            ok: false,
            reasonCode: 'METER_COVERAGE_MISSING',
        });
        const version = (history['versions'] as JSONObject[])[0];
        if (version === undefined) throw new Error('Missing fixture version');
        delete version['checkpoints'];
        expect(check(() => verifyHistoricalMeterEvidence(context, history, request))).toMatchObject({
            ok: false,
            reasonCode: 'CHECKPOINT_MISSING',
        });
    });

    test('a signing key compromise applies at the exact attestation timestamp', () => {
        const history = (copy()['poiEvidence'] as JSONObject)['historicalEvidence'] as JSONObject;
        const proof = (history['versions'] as JSONObject[])[0]?.['chargingStationProof'] as JSONObject;
        // The later checkpoint uses the same certifying identity. Isolate the earlier
        // attestation so that the two signing times cannot mask each other.
        history['versions'] = [{ chargingStationProof: proof }];
        const signer = (proof['attestations'] as JSONObject[])[0];
        if (signer === undefined) throw new Error('Missing fixture attestation');
        const certs = ((proof['roamingNetwork'] as JSONObject)['operator'] as JSONObject)[
            'signingKeyCertificates'
        ] as JSONObject[];
        const cert = certs.find(item => (item['signingKey'] as JSONObject)['@id'] === signer['keyId']);
        if (!cert) throw new Error('Missing attestation certificate');
        const signedAt = Date.parse(signer['signedAt'] as string);
        for (const keyId of [signer['keyId'], cert['keyId']]) {
            if (typeof keyId !== 'string') throw new Error('Missing signing or identity key ID');
            const run = (invalidFrom: number): Checked<HistoricalMeterVerification> =>
                check(() =>
                    verifyHistoricalMeterEvidence(context, history, request, {
                        revocations: [{ keyId, invalidFrom }],
                    }),
                );
            expect(run(signedAt + 1).ok).toBe(true);
            expect(run(signedAt)).toMatchObject({ ok: false, reasonCode: 'KEY_REVOKED' });
        }
    });

    test('a compromise at the second reading preserves the first selection in the refusal trace', () => {
        const keyId = verifyHistoricalMeterEvidence(context, evidence, request).bindings[0]?.key.canonicalId;
        if (keyId === undefined) throw new Error('Missing fixture key');
        const second = Date.parse('2026-06-01T10:30:00Z');
        const run = (invalidFrom: number, trace?: VerificationTrace): Checked<HistoricalMeterVerification> =>
            check(() =>
                verifyHistoricalMeterEvidence(context, evidence, request, { revocations: [{ keyId, invalidFrom }] }, trace),
            );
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
        const result = check(() =>
            verifyHistoricalMeterEvidence(
                context,
                history,
                request,
                {
                    witnesses,
                    requiredWitnesses: 1,
                    revocations: [
                        { keyId: signature['keyId'] as string, invalidFrom: Date.parse(signature['signedAt'] as string) },
                    ],
                },
                trace,
            ),
        );
        expect(result).toMatchObject({
            ok: false,
            reasonCode: role === 'witness' ? 'WITNESS_QUORUM_NOT_REACHED' : 'CHECKPOINT_QUORUM_NOT_REACHED',
        });
        const checkpointStep = trace.steps[0]?.children?.find(step => step.id === 'checkpoint.verify');
        expect(checkpointStep?.children).toContainEqual(
            expect.objectContaining({
                id: 'checkpoint.signature',
                keyId: signature['keyId'] as string,
                disposition: 'revoked',
            }),
        );
    });

    test('expired historical statements/certificates still verify at their own times; later checkpoints use their own authority', () => {
        const result = verifyHistoricalMeterEvidence(context, evidence, request);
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
        expect(() => verifyHistoricalMeterEvidence(context, evidence, request, { requiredWitnesses: 1 })).toThrow(/quorum/);
        const verified = verifyHistoricalMeterEvidence(context, evidence, request, { witnesses, requiredWitnesses: 1 });
        expect(verified.versions[0]?.publication).toBe('witnessed-checkpoint');
        expect(verified.checkpointPolicy).toEqual({ required: true, requiredWitnesses: 1, satisfied: true });
    });
    test('required publication holds where the commit is included in the authorized checkpoint the proof names', () => {
        const result = verifyHistoricalMeterEvidence(context, evidence, request, { requirePublication: true });
        expect(result.bindings).toHaveLength(2);
        expect(result.versions.map(version => version.publication)).toEqual(result.versions.map(() => 'rno-checkpoint'));
        expect(result.checkpointPolicy).toEqual({ required: true, requiredWitnesses: 0, satisfied: true });
    });
    test('missing inclusion stays pending, required inclusion fails, and malformed supplied inclusion cannot be ignored', () => {
        const changed = copy();
        const item = (changed['poiEvidence'] as JSONObject)['historicalEvidence'] as JSONObject;
        const version = (item['versions'] as JSONObject[])[0];
        if (version === undefined) throw new Error('Missing version');
        delete version['commitProof'];
        delete version['checkpoints'];
        expect(verifyHistoricalMeterEvidence(context, item, request).versions[0]?.publication).toBe('missing');
        expect(() => verifyHistoricalMeterEvidence(context, item, request, { requirePublication: true })).toThrow(/missing/);
        const original = copy();
        const originalEvidence = (original['poiEvidence'] as JSONObject)['historicalEvidence'] as JSONObject;
        const proof = (originalEvidence['versions'] as JSONObject[])[0]?.['commitProof'] as JSONObject;
        (proof['leaf'] as JSONObject)['commitId'] = 'ff'.repeat(32);
        expect(() => verifyHistoricalMeterEvidence(context, originalEvidence, request)).toThrow();
    });
    test('wrong EVSE, wrong time, insufficient local trust and compromise do not establish historical association', () => {
        expect(() => verifyHistoricalMeterEvidence(context, evidence, { ...request, evseId: 'FOREIGN' })).toThrow();
        expect(() =>
            verifyHistoricalMeterEvidence(context, evidence, {
                ...request,
                measurementTimes: [Date.parse('2026-06-02T00:00:00Z')],
            }),
        ).toThrow(/coverage/);
        expect(() =>
            TrustContext.create(anchor, KeyStatement.parse(operator['keyStatement']), {
                trustedIdentityKeyIds: [],
                at: context.evaluatedAt,
            }),
        ).toThrow();
        const result = verifyHistoricalMeterEvidence(context, evidence, request);
        expect(() =>
            verifyHistoricalMeterEvidence(context, evidence, request, {
                revocations: [{ keyId: result.bindings[0]?.key.id ?? '', invalidFrom: 0 }],
            }),
        ).toThrow(/coverage/);
        expect(
            verifyHistoricalMeterEvidence(context, evidence, request, {
                revocations: [{ keyId: result.bindings[0]?.key.id ?? '', invalidFrom: Date.parse('2026-07-01T00:00:00Z') }],
            }).bindings,
        ).toHaveLength(2);
    });
    test('the immutable historical observation preserves its actual statement digest and finite exact coverage', () => {
        const result = verifyHistoricalMeterEvidence(context, evidence, request);
        expect(result.bindings[0]?.evidence.historicalStatementDigest).not.toBe(context.keyStatementDigest);
        expect(Object.isFrozen(result.bindings[0]?.evidence.measurementTimes)).toBe(true);
        expect(() => verifyHistoricalMeterEvidence(context, evidence, { ...request, measurementTimes: [NaN] })).toThrow();
        expect(isObject(evidence)).toBe(true);
    });
});

test('historical permission remains offline-capable when the saved reference statement has expired today', () => {
    if (!isObject(evidence)) throw new Error('Missing historical evidence');
    const version = (evidence['versions'] as JSONObject[])[0];
    const oldOperator = (version?.['chargingStationProof'] as JSONObject)['roamingNetwork'] as JSONObject;
    const oldStatement = KeyStatement.parse((oldOperator['operator'] as JSONObject)['keyStatement']);
    expect(oldStatement.validUntil).toBeLessThan(context.evaluatedAt);
    const permission = HistoricalTrustContext.create(anchor, oldStatement, {
        trustedIdentityKeyIds: anchor.keys,
        clock: () => context.evaluatedAt,
    });
    expect(verifyHistoricalMeterEvidence(permission, evidence, request).bindings).toHaveLength(2);
    expect(permission.validUntil).toBe(context.evaluatedAt + 60000);
    expect(() =>
        HistoricalTrustContext.create(anchor, oldStatement, { trustedIdentityKeyIds: [], now: context.evaluatedAt }),
    ).toThrow();
});

describe('Historical operation deadline', () => {
    const statement = KeyStatement.parse(operator['keyStatement']);
    const start = context.evaluatedAt;

    test('checks the half-open operation interval independently of signed measurement times', () => {
        let now = start;
        const permission = HistoricalTrustContext.create(anchor, statement, {
            trustedIdentityKeyIds: anchor.keys,
            clock: () => now,
        });
        const verify = (): ReturnType<typeof verifyHistoricalMeterEvidence> =>
            verifyHistoricalMeterEvidence(permission, evidence, request);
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
                trustedIdentityKeyIds: anchor.keys,
                now: start,
            });
            clock.mockReturnValue(start + 60001);
            expect(() => verifyHistoricalMeterEvidence(stale, evidence, request)).toThrow(/operation deadline/);
        } finally {
            clock.mockRestore();
        }
    });

    test('applies the same deadline to authority lineages and refuses invalid clock readings', () => {
        let now = start;
        const lineage = HistoricalTrustContext.fromVerifiedAuthorities(
            context,
            [{ context, from: 0, until: Number.POSITIVE_INFINITY }],
            start,
            () => now,
        );
        expect(lineage.authorityAt(start)).toBe(context);
        for (now of [start - 1, NaN, Infinity, start + 60000])
            expect(() => lineage.authorityAt(start)).toThrow(/operation deadline/);
    });
});
