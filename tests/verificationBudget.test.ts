import { readFileSync } from 'node:fs';
import { describe, expect, test } from 'vitest';
import {
    check,
    hash,
    KeyStatement,
    parseJSON,
    parseJSONBytes,
    parseJSONObject,
    parseTrustedWitnesses,
    rootFromAuditPath,
    TrustAnchor,
    TrustContext,
    VerificationBudget,
    VerificationTrace,
    verifyHistoricalMeterEvidence,
    verifySignature,
    type JSONObject,
    type JSONValue,
    type VerificationLimits,
} from '../src/index.ts';
import { defined } from './helpers.ts';

const read = (file: string): string => readFileSync(new URL('./vectors/' + file, import.meta.url), 'utf8');
const poi = parseJSONObject(read('history-session.json'))['poiEvidence'] as JSONObject;
const bootstrap = poi['bootstrap'] as JSONObject;
const anchor = TrustAnchor.parse(bootstrap['trustAnchor'] as string);
const operator = bootstrap['keyStatement'] as JSONObject;
const statement = KeyStatement.parse(operator['keyStatement']);
const options = { at: Date.parse('2026-11-01T00:16:21Z'), trustedIdentityKeyIds: anchor.keys };
const context = TrustContext.create(anchor, statement, options);
const evidence = poi['historicalEvidence'] ?? null;
const policy = { witnesses: parseTrustedWitnesses(parseJSON(read('history-witnesses.json'))), requiredWitnesses: 1 };
const request = {
    evseId: 'DE*POI*E1*1',
    meterSerialNumber: 'CHARGY-POI-METER-001',
    keyFormat: 'spki-der' as const,
    measurementTimes: [Date.parse('2026-06-01T10:00:00Z'), Date.parse('2026-06-01T10:30:00Z')],
};
const history = (trace?: VerificationTrace): ReturnType<typeof verifyHistoricalMeterEvidence> =>
    verifyHistoricalMeterEvidence(context, evidence, request, policy, trace);

describe('Operation-wide verification limits', () => {
    test.each([-1, 0.1, Infinity, NaN, Number.MAX_SAFE_INTEGER + 1])('invalid limit %s fails as policy', value => {
        expect(check(() => new VerificationBudget({ limits: { maxHashes: value } }))).toMatchObject({
            ok: false,
            reasonCode: 'INVALID_POLICY',
        });
    });

    test('UTF-8 bytes and JSON depth are inclusive, including supplementary characters', () => {
        const input = '[["' + String.fromCodePoint(0x1f698) + '"]]';
        const bytes = new TextEncoder().encode(input);
        const limits = { maxDocumentBytes: bytes.length, maxNestingDepth: 2 };
        const budget = new VerificationBudget({ limits });
        expect(budget.run(() => parseJSONBytes(bytes))).toEqual(parseJSON(input));
        for (const parse of [(): JSONValue => parseJSON(input), (): JSONValue => parseJSONBytes(bytes)])
            expect(
                check(() => new VerificationBudget({ limits: { maxDocumentBytes: bytes.length - 1 } }).run(parse)),
            ).toMatchObject({ ok: false, reasonCode: 'DOCUMENT_TOO_LARGE', incomplete: true });
        expect(check(() => new VerificationBudget({ limits: { maxNestingDepth: 1 } }).run(() => parseJSON(input)))).toMatchObject(
            { ok: false, reasonCode: 'NESTING_LIMIT_EXCEEDED', incomplete: true },
        );
    });

    test('a rejected optional candidate cannot hide exhaustion or make an interrupted operation succeed', () => {
        const budget = new VerificationBudget({ limits: { maxSignatureVerifications: 0 } });
        const trace = new VerificationTrace();
        const result = check(() =>
            budget.run(() => {
                check(() => history(trace));
                return 'ignored failure';
            }),
        );
        expect(result).toMatchObject({ ok: false, incomplete: true, reasonCode: 'VERIFICATION_BUDGET_EXCEEDED' });
        expect(trace.steps[0]).toMatchObject({ result: 'incomplete', reasonCode: 'VERIFICATION_BUDGET_EXCEEDED' });
        expect(budget.usage.signatureVerifications).toBe(0);
        expect(history().bindings).toHaveLength(2);
    });

    test('abortion and timeout are separate from signature refusal and cannot be caught inside the budget', () => {
        let now = 100;
        const budget = new VerificationBudget({ clock: (): number => now, limits: { maxVerificationTimeMs: 5 } });
        const expired = check(() =>
            budget.run(() => {
                now += 5;
                return true;
            }),
        );
        expect(expired).toMatchObject({ ok: false, incomplete: true, reasonCode: 'VERIFICATION_TIMEOUT' });
        expect(budget.usage.elapsedMs).toBe(5);
        const controller = new AbortController();
        const cancelled = new VerificationBudget({ signal: controller.signal });
        expect(
            check(() =>
                cancelled.run(() => {
                    controller.abort();
                    return true;
                }),
            ),
        ).toMatchObject({ ok: false, incomplete: true, reasonCode: 'VERIFICATION_ABORTED' });
        const preAborted = new VerificationBudget({ signal: controller.signal });
        expect(
            check(() =>
                preAborted.run(() => {
                    throw new Error('must not execute');
                }),
            ),
        ).toMatchObject({ ok: false, reasonCode: 'VERIFICATION_ABORTED' });
    });

    test('a backwards clock is refused and a budget can neither restart nor replace an outer scope', () => {
        let now = 10;
        const budget = new VerificationBudget({ clock: (): number => now });
        expect(check(() => budget.run(() => --now))).toMatchObject({ ok: false, reasonCode: 'INVALID_POLICY' });
        expect(() => budget.run(() => true)).toThrow('one verification budget');
        expect(() => new VerificationBudget().run(() => new VerificationBudget().run(() => true))).toThrow(
            'one verification budget',
        );
        expect(() =>
            new VerificationBudget().run(() => {
                throw new TypeError('unexpected');
            }),
        ).toThrow(TypeError);
    });

    test('the cap counts nested trace steps, including parents, without retaining a partial success', () => {
        const trace = new VerificationTrace();
        const budget = new VerificationBudget({ limits: { maxTraceSteps: 2 } });
        expect(check(() => budget.run(() => history(trace)))).toMatchObject({
            ok: false,
            reasonCode: 'RESOURCE_LIMIT_EXCEEDED',
            incomplete: true,
        });
        expect(budget.usage.traceSteps).toBe(2);
        expect(trace.steps).toHaveLength(1);
        expect(trace.steps[0]?.children).toHaveLength(1);
        expect(trace.steps[0]?.children?.[0]?.result).toBe('incomplete');
        expect(trace.steps[0]?.result).toBe('incomplete');
    });

    test.each([
        ['maxHistoricalVersions', 0],
        ['maxMeasurementTimes', 1],
        ['maxMeterCandidates', 1],
        ['maxCheckpoints', 0],
    ] as const)('checks %s before verifying the first candidate', (name, value) => {
        const budget = new VerificationBudget({ limits: { [name]: value } });
        const result = check(() => budget.run(() => history()));
        expect(result.ok).toBe(false);
        if (!result.ok) {
            expect(result.incomplete).toBe(true);
            expect(result.error).toContain(name);
        }
        expect(budget.usage.signatureVerifications).toBe(0);
        expect(budget.usage.meterCandidates).toBe(0);
    });

    test('an exact budget preserves the result, nested decisions and original trust policy', () => {
        const reference = new VerificationTrace();
        const expected = history(reference);
        const measured = new VerificationBudget();
        const trace = new VerificationTrace();
        expect(measured.run(() => history(trace))).toEqual(expected);
        expect(JSON.stringify(trace)).toBe(JSON.stringify(reference));
        expect(measured.usage.materialCacheHits).toBeGreaterThan(0);
        expect(measured.usage.signatureCacheHits).toBeGreaterThan(0);
        expect(measured.usage.signatureVerifications).toBeGreaterThan(0);
        const limits: VerificationLimits = {
            maxHashes: measured.usage.hashes,
            maxSignatureVerifications: measured.usage.signatureVerifications,
            maxTraceSteps: measured.usage.traceSteps,
            maxMeterCandidates: 2,
            maxMeasurementTimes: 2,
            maxHistoricalVersions: 1,
            maxCheckpoints: 1,
        };
        const exact = new VerificationBudget({ limits });
        expect(exact.run(() => history(new VerificationTrace()))).toEqual(expected);
        expect(exact.usage.meterCandidates).toBe(2);
        expect(Object.isFrozen(exact.usage)).toBe(true);
        const short = new VerificationBudget({
            limits: { ...limits, maxSignatureVerifications: measured.usage.signatureVerifications - 1 },
        });
        expect(check(() => short.run(() => history(new VerificationTrace())))).toMatchObject({
            ok: false,
            reasonCode: 'VERIFICATION_BUDGET_EXCEEDED',
            incomplete: true,
        });
    });

    test('pre-parsed signatures are bounded and hashes accumulate across nested calls', () => {
        const limits = { maxSignatures: statement.signatures.length - 1 };
        expect(
            check(() => new VerificationBudget({ limits }).run(() => TrustContext.evaluate(anchor, statement, options))),
        ).toMatchObject({ ok: false, reasonCode: 'SIGNATURE_LIMIT_EXCEEDED', incomplete: true });
        const budget = new VerificationBudget({ limits: { maxHashes: 1 } });
        expect(check(() => budget.run(() => hash('sha256', hash('sha256', new Uint8Array()))))).toMatchObject({
            ok: false,
            reasonCode: 'VERIFICATION_BUDGET_EXCEEDED',
        });
        expect(budget.usage.hashes).toBe(1);
    });

    test('limits direct Merkle paths before hashing', () => {
        const digest = new Uint8Array(32);
        const budget = new VerificationBudget({ limits: { maxMerkleProofDepth: 0 } });
        expect(check(() => budget.run(() => rootFromAuditPath('sha256', digest, 0, 2, [digest])))).toMatchObject({
            ok: false,
            reasonCode: 'RESOURCE_LIMIT_EXCEEDED',
            incomplete: true,
        });
        expect(budget.usage.hashes).toBe(0);
    });

    test('signature reuse requires identical bytes, key and algorithm and ends with the operation', () => {
        const sig = defined(statement.signatures[0]);
        const key = defined(statement.identityKeys.find(item => item.id === sig.keyId));
        const other = defined(statement.identityKeys.find(item => item.id !== sig.keyId));
        const bytes = statement.signingBytes(sig.algorithm, sig.keyId);
        const verify = (): void => {
            verifySignature(sig.algorithm, key.key, bytes, sig.value);
        };
        const budget = new VerificationBudget();
        budget.run(() => {
            verify();
            verify();
            expect(() => {
                verifySignature(sig.algorithm, other.key, bytes, sig.value);
            }).toThrow();
            bytes[0] = (bytes[0] ?? 0) ^ 1;
            expect(verify).toThrow();
            expect(verify).toThrow();
        });
        expect(budget.usage).toMatchObject({ signatureVerifications: 4, signatureCacheHits: 1 });
        const next = new VerificationBudget();
        next.run(() => {
            statement.verifySignature(sig, key);
        });
        expect(next.usage).toMatchObject({ signatureVerifications: 1, signatureCacheHits: 0 });
    });
});
