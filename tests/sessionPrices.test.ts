import { readFileSync } from 'node:fs';
import { createHash, createPrivateKey, sign } from 'node:crypto';
import { describe, expect, test } from 'vitest';
import {
    check,
    VerificationBudget,
    VerificationTrace,
    parseJSON,
    prettyJSON,
    TrustAnchor,
    KeyStatement,
    HistoricalTrustContext,
    assessSessionPriceEvidence,
    verifySessionPriceEvidence,
    parseTrustedWitnesses,
    verifyAuthorizedCheckpoint,
    Checkpoint,
    SessionPriceAgreement,
    type JSONObject,
} from '../src/index.ts';
import { grossRates, type GrossRates } from '../src/verifier/grossRates.ts';
import { canonicalJSONBytes, parseSessionPriceEvidence } from '../src/index.ts';
const input = (name: string): JSONObject =>
    parseJSON(readFileSync(new URL(`./vectors/session-price-${name}.json`, import.meta.url), 'utf8')) as JSONObject;
function example(
    name: string = 'ed',
    clock: () => number = () => Date.parse('2026-11-01T00:16:21Z'),
): {
    context: HistoricalTrustContext;
    evidence: JSONObject;
    request: { evseId: string; meterSerialNumber: string; chargingStarted: number; startDocumentSHA256: string };
} {
    const raw = input(name),
        poi = raw['poiEvidence'] as JSONObject,
        bootstrap = poi['bootstrap'] as JSONObject,
        anchor = TrustAnchor.parse(bootstrap['trustAnchor'] as string);
    const context = HistoricalTrustContext.create(
        anchor,
        KeyStatement.parse((bootstrap['keyStatement'] as JSONObject)['keyStatement']),
        { trustedIdentityKeyIds: anchor.keys, clock },
    );
    return {
        context,
        evidence: poi['priceEvidence'] as JSONObject,
        request: {
            evseId: 'DE*POI*E1*1',
            meterSerialNumber: 'CHARGY-POI-METER-001',
            chargingStarted: Date.parse('2026-06-01T10:00:00Z'),
            startDocumentSHA256: createHash('sha256')
                .update(raw['ocmfBegin'] as string)
                .digest('hex'),
        },
    };
}
describe('CPO price assignment and separate publication evidence', () => {
    test.each([
        { consentPolicy: { expectedEphemeralKeyThumbprint: 'A'.repeat(64) } },
        { consentPolicy: { expectedReceiptSHA256: '00'.repeat(31) } },
        { revocations: [{ keyId: 'irrelevant', invalidFrom: Infinity }] },
    ])('refuses malformed local constraints before price selection %o', policy => {
        const { context, request, evidence } = example();
        const trace = new VerificationTrace();
        expect(check(() => assessSessionPriceEvidence(context, evidence, request, policy, trace))).toMatchObject({
            ok: false,
            reasonCode: 'INVALID_POLICY',
        });
        expect(trace.steps[0]?.children).toBeUndefined();
    });

    test.each([
        ['role', 'customer'],
        ['startDocumentSHA256', '01'],
        ['priceStatementDigest', 'A'.repeat(64)],
        ['signer', 'foreign'],
        ['keyId', '00'.repeat(32)],
    ])('reports an invalid assignment for a changed %s without rejecting the original statement signature', (field, value) => {
        const { context, request, evidence } = example();
        (evidence['agreement'] as JSONObject)[field] = value;
        const trace = new VerificationTrace();
        const result = assessSessionPriceEvidence(context, evidence, request, {}, trace);
        expect(result.signatures).toBe('valid');
        expect(result.agreement).toBe('invalid');
        expect(result.selected).toBeUndefined();
        expect(result.reasonCodes).toContain('PRICE_AGREEMENT_INVALID');
        expect(trace.steps[0]?.children).toContainEqual(expect.objectContaining({ id: 'price.agreement', result: 'invalid' }));
    });

    test.each([
        ['publicationReceipts', 65],
        ['witnessCandidates', 33],
    ] as const)('limits untrusted %s lists', (field, count) => {
        const { context, request, evidence } = example();
        evidence[field] = Array.from({ length: count }, () => null);
        expect(() => verifySessionPriceEvidence(context, evidence, request)).toThrow(
            'Too many publication receipts or recommendations',
        );
    });

    test('a supplied price proof without its checkpoint is invalid even with an optional publication policy', () => {
        const { context, request, evidence } = example();
        delete evidence['checkpoints'];
        const result = assessSessionPriceEvidence(context, evidence, request);
        expect(result.publication).toBe('invalid');
        expect(result.diagnostics).toContain('Missing price checkpoint');
        expect(result.reasonCodes).toContain('CHECKPOINT_INVALID');
    });

    test('a price limit interrupts both assessment and strict verification before selecting a tariff', () => {
        const { context, request, evidence } = example();
        for (const verify of [assessSessionPriceEvidence, verifySessionPriceEvidence]) {
            const budget = new VerificationBudget({ limits: { maxPriceStatements: 0 } });
            expect(check(() => budget.run(() => verify(context, evidence, request)))).toMatchObject({
                ok: false,
                incomplete: true,
                reasonCode: 'RESOURCE_LIMIT_EXCEEDED',
            });
            expect(budget.usage.signatureVerifications).toBe(0);
        }
    });

    test('a shared budget covers related checkpoints and preserves an unbound price decision', () => {
        const { context, request, evidence } = example();
        delete evidence['agreement'];
        const trace = new VerificationTrace();
        const budget = new VerificationBudget({ limits: { maxCheckpoints: 1 } });
        const report = budget.run(() => verifySessionPriceEvidence(context, evidence, request, {}, trace));
        expect(report.applicability).toBe('unbound');
        expect(trace.steps[0]?.result).toBe('not-proven');
        expect(budget.usage.signatureCacheHits).toBeGreaterThan(0);
        const overflow = new VerificationBudget({ limits: { maxCheckpoints: 1 } });
        const relatedCheckpoints = [{ checkpoint: null, operator: null }];
        expect(
            check(() => overflow.run(() => assessSessionPriceEvidence(context, evidence, request, { relatedCheckpoints }))),
        ).toMatchObject({ ok: false, incomplete: true, reasonCode: 'RESOURCE_LIMIT_EXCEEDED' });
    });

    test('rejects a future start and an unknown session context independently of resource limits', () => {
        const { context, request, evidence } = example();
        expect(() =>
            verifySessionPriceEvidence(context, evidence, { ...request, chargingStarted: context.evaluatedAt + 1 }),
        ).toThrow('Invalid original price context');
        expect(() => verifySessionPriceEvidence(context, { ...evidence, '@context': 'foreign' }, request)).toThrow(
            'Unsupported session price evidence',
        );
    });

    test.each(['ed', 'pqc'])(
        '%s uses the existing generic signature algorithms and a fixed price at the original start',
        name => {
            const e = example(name),
                result = verifySessionPriceEvidence(e.context, e.evidence, e.request);
            expect(result.signatures).toBe('valid');
            expect(result.agreement).toBe('valid');
            expect(result.applicability).toBe('bound');
            expect(result.publication).toBe('valid');
            expect(result.selected?.statement['algorithm']).toBe(name === 'ed' ? 'Ed25519' : 'ML-DSA-65');
            expect(result.publicationBeforeStart).toBe('not-proven');
            expect(result.customerConsent).toBe('not-proven');
            expect(result.witnessedBy).toEqual([]);
        },
    );
    test('signed decimals survive serialization and are never normalized through binary floating point', () => {
        const e = example('decimal'),
            result = verifySessionPriceEvidence(e.context, parseJSON(prettyJSON(e.evidence)), e.request);
        expect(result.selected?.rates?.energyPerKWh).toBe('0.3500');
        expect(result.applicability).toBe('bound');
    });
    test('missing or tampered assignment cannot establish binding', () => {
        const e = example();
        delete e.evidence['agreement'];
        expect(verifySessionPriceEvidence(e.context, e.evidence, e.request).applicability).toBe('unbound');
        const changed = example();
        (changed.evidence['agreement'] as JSONObject)['startDocumentSHA256'] = 'ff'.repeat(32);
        expect(verifySessionPriceEvidence(changed.context, changed.evidence, changed.request).agreement).toBe('invalid');
    });
    test('publication is separate and requires supplied inclusion and explicit witness authority', () => {
        const e = example();
        delete e.evidence['priceStatementProofs'];
        delete e.evidence['checkpoints'];
        const pending = verifySessionPriceEvidence(e.context, e.evidence, e.request);
        expect(pending.applicability).toBe('bound');
        expect(pending.publication).toBe('missing');
        const complete = example();
        const report = assessSessionPriceEvidence(complete.context, complete.evidence, complete.request, {
            requiredWitnesses: 1,
        });
        expect(report.publication).toBe('invalid');
        expect(report.checkpointPolicy.satisfied).toBe(false);
        expect(() =>
            verifySessionPriceEvidence(complete.context, complete.evidence, complete.request, { requiredWitnesses: 1 }),
        ).toThrow(/Required price publication evidence is invalid/);
        const witnesses = parseTrustedWitnesses(
            parseJSON(readFileSync(new URL('./vectors/history-witnesses.json', import.meta.url), 'utf8')),
        );
        expect(
            verifySessionPriceEvidence(complete.context, complete.evidence, complete.request, { witnesses, requiredWitnesses: 1 })
                .publication,
        ).toBe('valid');
    });
    test('the shared checkpoint authority independently rejects malformed compromise times', () => {
        const e = example(),
            entry = (e.evidence['checkpoints'] as JSONObject[])[0];
        if (entry === undefined) throw new Error('Missing checkpoint');
        expect(() =>
            verifyAuthorizedCheckpoint(e.context, Checkpoint.parse(entry['checkpoint']), entry['operator'] ?? null, {
                revocations: [{ keyId: 'test', invalidFrom: NaN }],
            }),
        ).toThrow(/compromise/);
    });
    test('foreign subjects and revoked CPO keys are refused without importing authority from evidence', () => {
        const e = example();
        expect(() => verifySessionPriceEvidence(e.context, e.evidence, { ...e.request, evseId: 'FOREIGN' })).toThrow();
        const keyId = ((e.evidence['priceStatements'] as JSONObject[])[0] as JSONObject)['keyId'] as string;
        expect(
            verifySessionPriceEvidence(e.context, e.evidence, e.request, { revocations: [{ keyId, invalidFrom: 0 }] }).signatures,
        ).toBe('invalid');
        expect(() =>
            HistoricalTrustContext.create(
                e.context.authorizedAnchor,
                KeyStatement.parse(
                    (((input('ed')['poiEvidence'] as JSONObject)['bootstrap'] as JSONObject)['keyStatement'] as JSONObject)[
                        'keyStatement'
                    ],
                ),
                { trustedIdentityKeyIds: [] },
            ),
        ).toThrow();
    });
    test('a flat fee without a step size is a gross rate, as a FLAT price component has none; energy and time need one', () => {
        const rates = (components: string): GrossRates | undefined =>
            grossRates('EUR', [parseJSON(`{"priceComponents":[${components}]}`) as JSONObject]);
        expect(rates('{"type":"FLAT","price":1.00},{"type":"ENERGY","price":0.65,"stepSize":1}')).toEqual({
            currency: 'EUR',
            flatFee: '1.00',
            energyPerKWh: '0.65',
        });
        expect(rates('{"type":"FLAT","price":1.00},{"type":"TIME","price":2.40,"stepSize":60}')).toEqual({
            currency: 'EUR',
            flatFee: '1.00',
            timePerHour: '2.40',
        });
        expect(rates('{"type":"FLAT","price":1.00,"stepSize":1}')).toBeUndefined();
        expect(rates('{"type":"FLAT","price":1.00,"stepSize":null}')).toBeUndefined();
        expect(rates('{"type":"ENERGY","price":0.65}')).toBeUndefined();
        expect(rates('{"type":"TIME","price":2.40,"stepSize":0}')).toBeUndefined();
    });
    test.each([
        ['contract', 'chargy-contract-gross-rates/v1', 'bound'],
        ['adhoc', 'chargy-gross-rates/v1', 'bound'],
        ['contract', 'chargy-gross-rates/v1', 'unsupported'],
        ['adhoc', 'chargy-contract-gross-rates/v1', 'unsupported'],
        ['subscription', 'chargy-contract-gross-rates/v1', 'unsupported'],
    ])(
        'an assignment of a session %s of the profile %s is %s: through an e-mobility provider, of the price its CPO charges the provider, of the profile of contracts',
        (mode, profile, applicability) => {
            // The CPO test key of the vector: Ed25519 of the seed 161, signing deterministically.
            const key = createPrivateKey({
                key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32, 161)]),
                format: 'der',
                type: 'pkcs8',
            });
            const e = example(),
                agreement = e.evidence['agreement'] as JSONObject;
            agreement['chargingMode'] = mode;
            agreement['pricingProfile'] = profile;
            agreement['value'] = sign(null, SessionPriceAgreement.parse(agreement).signingBytes(), key).toString('base64');
            const result = verifySessionPriceEvidence(e.context, e.evidence, e.request);
            expect(result.agreement).toBe('valid');
            expect(result.applicability).toBe(applicability);
            expect(result.selected?.rates?.energyPerKWh).toBe('0.35');
        },
    );
});

describe('Mandatory price publication', () => {
    test('retains the selection for diagnostics but refuses a mandatory missing checkpoint', () => {
        const e = example();
        delete e.evidence['priceStatementProofs'];
        delete e.evidence['checkpoints'];
        for (const policy of [{ requirePublication: true }, { requiredWitnesses: 1 }]) {
            const trace = new VerificationTrace();
            const report = assessSessionPriceEvidence(e.context, e.evidence, e.request, policy, trace);
            expect(report.reasonCodes).toEqual(['CHECKPOINT_MISSING']);
            expect(trace.steps[0]?.children).toEqual(
                expect.arrayContaining([
                    expect.objectContaining({ id: 'price.applicability', result: 'valid' }),
                    expect.objectContaining({ id: 'price.publication', result: 'missing' }),
                ]),
            );
            expect(report.applicability).toBe('bound');
            expect(report.selected).toBeDefined();
            expect(report.publication).toBe('missing');
            expect(report.checkpointPolicy).toMatchObject({ required: true, satisfied: false });
            expect(() => verifySessionPriceEvidence(e.context, e.evidence, e.request, policy)).toThrow(
                /publication evidence is missing/,
            );
        }
        expect(() => verifySessionPriceEvidence(e.context, e.evidence, e.request, { requiredWitnesses: -1 })).toThrow(
            /witness policy/,
        );
    });

    test('reports a failed price before a missed publication and reports success for verified inclusion', () => {
        const e = example();
        const policy = { requirePublication: true };
        expect(verifySessionPriceEvidence(e.context, e.evidence, e.request, policy).checkpointPolicy).toEqual({
            required: true,
            requiredWitnesses: 0,
            satisfied: true,
        });
        e.evidence['priceStatements'] = [];
        const report = assessSessionPriceEvidence(e.context, e.evidence, e.request, policy);
        expect(report.checkpointPolicy.satisfied).toBe(false);
        expect(report.reasonCodes).toEqual(['PRICE_MISSING', 'CHECKPOINT_MISSING']);
        expect(report.diagnostics).not.toContain('Required price publication evidence is incomplete');
        // The price is refused first, so verify reports it instead of throwing for the publication.
        expect(verifySessionPriceEvidence(e.context, e.evidence, e.request, policy).reasonCodes).toEqual([
            'PRICE_MISSING',
            'CHECKPOINT_MISSING',
        ]);
    });

    test('names a missed required publication in the diagnostics of WWCP_POI3, for requirePublication only', () => {
        const e = example();
        delete e.evidence['priceStatementProofs'];
        delete e.evidence['checkpoints'];
        expect(assessSessionPriceEvidence(e.context, e.evidence, e.request, { requirePublication: true }).diagnostics).toContain(
            'Required price publication evidence is incomplete',
        );
        expect(assessSessionPriceEvidence(e.context, e.evidence, e.request, { requiredWitnesses: 1 }).diagnostics).not.toContain(
            'Required price publication evidence is incomplete',
        );
        // An unsupported profile reaches the end of the checks of WWCP_POI3 as well: named, besides its price failure.
        const key = createPrivateKey({
            key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32, 161)]),
            format: 'der',
            type: 'pkcs8',
        });
        const agreement = e.evidence['agreement'] as JSONObject;
        agreement['chargingMode'] = 'contract';
        agreement['value'] = sign(null, SessionPriceAgreement.parse(agreement).signingBytes(), key).toString('base64');
        const unsupported = assessSessionPriceEvidence(e.context, e.evidence, e.request, { requirePublication: true });
        expect(unsupported.applicability).toBe('unsupported');
        expect(unsupported.reasonCodes).toEqual(['PRICE_PROFILE_UNSUPPORTED', 'CHECKPOINT_MISSING']);
        expect(unsupported.diagnostics).toContain('Required price publication evidence is incomplete');
    });

    test('does not release an early price result when authorization expires during evaluation', () => {
        let now = Date.parse('2026-11-01T00:16:21Z');
        const e = example('ed', () => now);
        e.evidence['priceStatements'] = [];
        const request = {
            ...e.request,
            get evseId(): string {
                now += 60000;
                return e.request.evseId;
            },
        };
        expect(() => assessSessionPriceEvidence(e.context, e.evidence, request)).toThrow(/operation deadline/);
    });

    test('checks the operation deadline for reports and direct checkpoint verification', () => {
        let now = Date.parse('2026-11-01T00:16:21Z');
        const e = example('ed', () => now);
        const entry = (e.evidence['checkpoints'] as JSONObject[])[0];
        if (entry === undefined) throw new Error('Missing checkpoint');
        const cp = Checkpoint.parse(entry['checkpoint']);
        now += 60000;
        expect(() => assessSessionPriceEvidence(e.context, e.evidence, e.request)).toThrow(/operation deadline/);
        expect(() => verifySessionPriceEvidence(e.context, e.evidence, e.request)).toThrow(/operation deadline/);
        expect(() => verifyAuthorizedCheckpoint(e.context, cp, entry['operator'] ?? null)).toThrow(/operation deadline/);
    });
});

test('binds the signed agreement to every declared field except its signature', () => {
    const { evidence } = example();
    const raw = evidence['agreement'] as JSONObject;
    const unsigned = { ...raw };
    delete unsigned['value'];
    expect(SessionPriceAgreement.parse(raw).signingBytes()).toEqual(canonicalJSONBytes(unsigned));
    for (const key of Object.keys(raw)) {
        const missing = { ...raw };
        Reflect.deleteProperty(missing, key);
        expect(() => SessionPriceAgreement.parse(missing)).toThrow();
        expect(() => SessionPriceAgreement.parse({ ...raw, [key]: 42 })).toThrow();
    }
});

test('rejects unknown agreement properties, roles, contexts, malformed timestamps and digests', () => {
    const raw = example().evidence['agreement'] as JSONObject;
    const patches: JSONObject[] = [
        { extra: true },
        { role: 'eMobilityProvider' },
        { '@context': 'foreign' },
        { startDocumentSHA256: 'A'.repeat(64) },
        { priceStatementDigest: 'a'.repeat(63) },
        { chargingStarted: '2026-06-01' },
        { signedAt: '2026-06-01' },
    ];
    for (const patch of patches) expect(() => SessionPriceAgreement.parse({ ...raw, ...patch })).toThrow();
});

test('keeps publication receipts and untrusted witness suggestions separately bounded', () => {
    const { evidence } = example();
    const publicationReceipts = Array.from({ length: 64 }, () => ({}));
    const witnessCandidates = Array.from({ length: 32 }, () => ({}));
    const full = { ...evidence, publicationReceipts, witnessCandidates };
    const result = parseSessionPriceEvidence(full);
    expect(result.publicationReceipts).toHaveLength(64);
    expect(result.witnessCandidates).toHaveLength(32);
    expect(() => parseSessionPriceEvidence({ ...full, publicationReceipts: [...publicationReceipts, {}] })).toThrow(/Too many/);
    expect(() => parseSessionPriceEvidence({ ...full, witnessCandidates: [...witnessCandidates, {}] })).toThrow(/Too many/);
    expect(() => parseSessionPriceEvidence({ ...full, extra: true })).toThrow();
});

test('rejects duplicate dimensions, conditional prices, VAT and invalid step sizes in gross rates', () => {
    const energy = { type: 'ENERGY', price: 1, stepSize: 1 };
    const time = { ...energy, type: 'TIME' };
    const flat = { type: 'FLAT', price: 0 };
    const rates = (...priceComponents: JSONObject[]): GrossRates | undefined =>
        grossRates('EUR', [{ priceComponents, restrictions: {} }]);
    expect(rates(energy, time, flat)).toEqual({ currency: 'EUR', energyPerKWh: '1', timePerHour: '1', flatFee: '0' });
    for (const component of [energy, time, flat]) {
        expect(rates(component, component)).toBeUndefined();
        expect(rates({ ...component, vat: 19 })).toBeUndefined();
        expect(rates({ ...component, price: -1 })).toBeUndefined();
    }
    for (const stepSize of [0, -1, 1.5])
        for (const component of [energy, time]) expect(rates({ ...component, stepSize })).toBeUndefined();
    expect(rates({ ...flat, stepSize: 1 })).toBeUndefined();
    expect(grossRates('EUR', [{ priceComponents: [time], restrictions: { minDuration: 1 } }])).toBeUndefined();
});

test('rejects conflicting authenticated station and price heads even when the price proof alone verifies', () => {
    const { context, request } = example();
    const path = new URL('./vectors/chargy/POIPrices/checkpoint-fork.chargy', import.meta.url);
    const poi = (parseJSON(readFileSync(path, 'utf8')) as JSONObject)['poiEvidence'] as JSONObject;
    const evidence = poi['priceEvidence'] as JSONObject;
    const agreement = evidence['agreement'] as JSONObject;
    const bound = { ...request, startDocumentSHA256: agreement['startDocumentSHA256'] as string };
    const history = poi['historicalEvidence'] as JSONObject;
    const [version] = history['versions'] as JSONObject[];
    const relatedCheckpoints = version?.['checkpoints'] as { checkpoint: JSONObject; operator: JSONObject }[];
    expect(verifySessionPriceEvidence(context, evidence, bound).publication).toBe('valid');
    const result = verifySessionPriceEvidence(context, evidence, bound, { relatedCheckpoints });
    expect(result.publication).toBe('invalid');
    expect(result.diagnostics.join(' ')).toContain('Conflicting');
});

// 14.4 since WWCP_POI 293e5fc: 2^53 - 1 is the highest integer every JSON reader holds exactly.
test('energy and time have a gross rate up to a step size of 2^53 - 1', () => {
    const ratesOf = (type: string, stepSize: string): GrossRates | undefined =>
        grossRates('EUR', [
            parseJSON(`{"priceComponents":[{"type":"${type}","price":0.35,"stepSize":${stepSize}}]}`) as JSONObject,
        ]);
    for (const [type, field] of [
        ['ENERGY', 'energyPerKWh'],
        ['TIME', 'timePerHour'],
    ] as const) {
        for (const stepSize of ['1', '9007199254740991'])
            expect(ratesOf(type, stepSize)).toEqual({ currency: 'EUR', [field]: '0.35' });
        for (const stepSize of ['0', '-1', '0.5', '9007199254740992', '9223372036854775807'])
            expect(ratesOf(type, stepSize), `${type} ${stepSize}`).toBeUndefined();
    }
});
