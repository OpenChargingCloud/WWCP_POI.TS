import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { CoseAlgorithms, CoseCurves, CoseHeaders, CoseKey, CoseSign1, HeaderLabel, cbor, label } from '@vanaheimr/cose';
import { describe, expect, it } from 'vitest';
import { AT, defined, readText } from './helpers.ts';
import {
    check,
    createVerificationReport,
    decodeVerificationReportMcbor,
    encodeVerificationReportToMcbor,
    MAX_EVIDENCE_BYTES,
    parseVerificationReport,
    replayVerificationReport,
    REPORT_CONTENT_TYPE,
    REPORT_SOFTWARE,
    serializeVerificationReport,
    signVerificationReportCose,
    TIME_ZONE_DATABASE_VERSION,
    verifyVerificationReportCose,
    type ReportInput,
    type VerificationReportPlan,
} from '../src/index.ts';

const sha = (data: string | Uint8Array): string => createHash('sha256').update(data).digest('hex');
const bytes = (text: string): Uint8Array => new TextEncoder().encode(text);
const network = bytes(readText('published/QA.json'));
const xml = bytes(readText('published/EM-LAB-DCC-2026-0815.xml'));
const inputs = [
    { role: 'network', bytes: network },
    { role: 'ptb-xml', bytes: xml },
] as const;
const plan = {
    profile: 'qi-bundle',
    evaluatedAt: Date.parse(AT),
    authoritySha256: sha(network),
    target: { evseId: 'DE*GEF*E2*1' },
    policy: {},
} as const;
// The creation time of the reports below: a day after they evaluate A17, by a fixed wall clock.
const CREATED = Date.parse('2026-12-22T12:00:00Z');
const fixed = { clock: (): number => 0, now: (): number => CREATED };
const testKey = (seed: number): CoseKey =>
    CoseKey.fromOkpPrivateKey(CoseCurves.Ed25519, new Uint8Array(32).fill(seed), {
        algorithm: CoseAlgorithms.Ed25519,
    });
const signer = testKey(3);
const pub = signer.publicKey();
const accepted = createVerificationReport(plan, inputs, fixed);
const json = serializeVerificationReport(accepted);
const mcbor = encodeVerificationReportToMcbor(accepted);
const signed = signVerificationReportCose(accepted, signer);

describe('Versioned verification reports', () => {
    it('binds the effective policy, evaluation time, software and trace to A17', () => {
        const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as typeof REPORT_SOFTWARE;
        expect(REPORT_SOFTWARE).toEqual({ name: pkg.name, version: pkg.version });
        expect(accepted).toMatchObject({
            version: 1,
            profile: 'qi-bundle',
            timeBasis: 'evaluation',
            evaluatedAt: Date.parse(AT),
            timeZoneDatabase: TIME_ZONE_DATABASE_VERSION,
            policy: { requirePassingCalibration: true, requireAccreditedCalibration: true },
            decision: {
                result: 'valid',
                finding: { complianceLevel: 'calibrated', validUntil: Date.parse('2034-12-20T00:00:00Z') },
            },
        });
        expect(accepted.steps[0]?.children?.[0]).toMatchObject({ id: 'qi.ptb.parse', inputDigest: sha(xml) });
        expect(accepted.algorithms).toEqual(['ES256', 'ML-DSA-65', 'ML-DSA-87', 'sha256']);
        expect(accepted.usage).toMatchObject({ traceSteps: 11, elapsedMs: 0 });
        expect(accepted.usage.signatureVerifications).toBeGreaterThan(0);
        expect(accepted.usage.hashes).toBeGreaterThan(0);
        expect(Object.isFrozen(accepted.steps[0]?.children)).toBe(true);
        expect(Object.isFrozen(accepted.policy)).toBe(true);
    });

    it('preserves original octets and provenance only with explicit disclosure', () => {
        expect(accepted.inputs[1]).toEqual({ role: 'ptb-xml', byteLength: xml.length, sha256: sha(xml) });
        expect(json).not.toMatch(/ACM-2026|DE\*GEF\*E2|base64|<Signature/u);
        const mutable = xml.slice();
        const full = createVerificationReport(
            plan,
            [inputs[0], { role: 'ptb-xml', bytes: mutable, source: 'lab', receivedAt: 123 }],
            {
                evidence: 'full',
                clock: () => {
                    mutable.fill(0);
                    return 0;
                },
                now: fixed.now,
            },
        );
        expect(full.decision).toEqual(accepted.decision);
        expect(full.inputs[1]).toMatchObject({ source: 'lab', receivedAt: 123, base64: Buffer.from(xml).toString('base64') });
        expect(full.target).toEqual(plan.target);
        expect(full.inputsSha256).not.toBe(accepted.inputsSha256);
        const parsed = decodeVerificationReportMcbor(encodeVerificationReportToMcbor(full));
        expect(replayVerificationReport(parsed, plan, undefined, fixed)).toEqual(full);
        expect(() =>
            serializeVerificationReport({ ...full, inputs: full.inputs.map(item => ({ ...item, base64: '' })) }),
        ).toThrow();
        expect(() => parseVerificationReport(serializeVerificationReport(full).replace('"lab"', '"LAB"'))).toThrow();
    });

    it('reproduces canonical JSON, deterministic mCBOR and COSE bytes with a fixed clock', () => {
        expect(sha(json)).toBe('257736d3f41c2a33d5f4f1afdb1f0474b069ac5ba22836090cf734d50cd66cb4');
        expect(sha(mcbor)).toBe('d8da1afb5a3640ed0ab4b376bae322f7cc3bef557d98dc8f6eb4f40ed5d51818');
        expect(sha(signed)).toBe('10a45f2ccd21f8aca7acf78b0976b4dca61cb25622a94ff93417b6dafc714c57');
        expect(parseVerificationReport(json)).toEqual(accepted);
        expect(decodeVerificationReportMcbor(mcbor)).toEqual(accepted);
        expect(encodeVerificationReportToMcbor(parseVerificationReport(json))).toEqual(mcbor);
        const envelope = CoseSign1.parse(signed);
        expect(envelope.payload).toEqual(mcbor);
        expect(envelope.verify(pub, { expectedAlgorithm: CoseAlgorithms.Ed25519 }).verified).toBe(true);
        expect(verifyVerificationReportCose(signed, pub)).toMatchObject({ report: accepted, algorithm: 'Ed25519' });
    });

    it('rejects duplicate fields, noncanonical encodings, unknown decisions and malformed metadata', () => {
        for (const changed of [
            ' ' + json,
            json.replace('{', '{"version":1,'),
            json.replace('"version":1', '"version":2'),
            json.replace('"profile":', '"extra":true,"profile":'),
            json.replace('qi.ptb.item', 'qi.unknown'),
            json.replace('"requirement":"A17"', '"requirement":"A18"'),
            json.replace('"traceSteps":11', '"traceSteps":10'),
            json.replace('"elapsedMs":0', '"elapsedMs":0.1'),
            json.replace('"elapsedMs":0', '"elapsedMs":-1'),
            json.replace('"requirePassingCalibration":true', '"requirePassingCalibration":false'),
            json.replace('"calibrated"', '"certain"'),
            json.replace('"result":"valid"', '"result":"missing"'),
            json.replace('"role":"network"', '"role":"session"'),
            json.replace('"role":"network"', '"role":"network","base64":""'),
        ]) {
            expect(changed).not.toBe(json);
            expect(check(() => parseVerificationReport(changed))).toMatchObject({ ok: false, reasonCode: 'REPORT_INVALID' });
        }
        for (const data of [mcbor.slice(1), new Uint8Array([...mcbor, 0]), Uint8Array.of(0xbf, 0xff), Uint8Array.of(0xa0)])
            expect(check(() => decodeVerificationReportMcbor(data))).toMatchObject({ ok: false, reasonCode: 'REPORT_INVALID' });
    });

    it('refuses changed policy, provenance, decisions and semantically equivalent JSON reformatting on replay', () => {
        expect(replayVerificationReport(accepted, plan, inputs, fixed)).toEqual(accepted);
        expect(() => replayVerificationReport(accepted, plan)).toThrow('detached');
        const other = { ...plan, policy: { requirePassingCalibration: false } };
        expect(createVerificationReport(other, inputs, fixed).configurationSha256).not.toBe(accepted.configurationSha256);
        expect(() => replayVerificationReport(accepted, other, inputs)).toThrow('not reproduced');
        expect(() => replayVerificationReport(accepted, { ...plan, evaluatedAt: plan.evaluatedAt + 1 }, inputs)).toThrow(
            'not reproduced',
        );
        expect(() => replayVerificationReport(accepted, plan, [inputs[0], { ...inputs[1], source: 'new' }])).toThrow(
            'not reproduced',
        );
        const altered = parseVerificationReport(json.replace('"calibrated"', '"full-metrological-chain"'));
        expect(() => replayVerificationReport(altered, plan, inputs)).toThrow('not reproduced');
        const spaced = new Uint8Array([...network, 32]);
        const withSpace = { ...plan, authoritySha256: sha(spaced) };
        const revised = [{ ...inputs[0], bytes: spaced }, inputs[1]];
        expect(createVerificationReport(withSpace, revised).decision).toEqual(accepted.decision);
        expect(() => replayVerificationReport(accepted, withSpace, revised)).toThrow('not reproduced');
        expect(createVerificationReport(plan, revised).decision).toEqual({ result: 'invalid', reasonCode: 'TRUST_MISMATCH' });
    });

    it('authenticates refusals and requires a fresh local run before signing', () => {
        const wrong = { ...plan, target: { evseId: 'DE*GEF*E1*1' } };
        const refused = createVerificationReport(wrong, inputs, fixed);
        const result = verifyVerificationReportCose(signVerificationReportCose(refused, signer), pub);
        expect(result.report.decision).toEqual({ result: 'invalid', reasonCode: 'QI_TARGET_MISMATCH' });
        expect(() => signVerificationReportCose(result.report, signer)).toThrow('replay');
        expect(() => signVerificationReportCose({ ...accepted }, signer)).toThrow('replay');
        expect(() => signVerificationReportCose(parseVerificationReport(json), signer)).toThrow('replay');
        expect(signVerificationReportCose(replayVerificationReport(result.report, wrong, inputs, fixed), signer)).toEqual(
            signVerificationReportCose(refused, signer),
        );
    });

    it('accepts algorithm-pinned ML-DSA and composite report keys and refuses an implicit algorithm', () => {
        for (const [algorithm, size] of [
            [CoseAlgorithms.MLDSA65, 32],
            [CoseAlgorithms.MLDSA44_Ed25519, 64],
        ] as const) {
            const key = CoseKey.fromAkpSeed(algorithm, new Uint8Array(size).fill(8));
            const envelope = signVerificationReportCose(accepted, key);
            expect(verifyVerificationReportCose(envelope, key.publicKey())).toMatchObject({
                algorithm: algorithm.name,
                report: accepted,
            });
        }
        const unbound = CoseKey.fromOkpPrivateKey(CoseCurves.Ed25519, new Uint8Array(32).fill(3));
        expect(() => signVerificationReportCose(accepted, unbound)).toThrow('explicit');
        expect(() => verifyVerificationReportCose(signed, unbound.publicKey())).toThrow('algorithm');
    });

    it('rejects a wrong signer, modified signature, missing tag and foreign protected content type', () => {
        const changed = signed.slice();
        changed[changed.length - 1] = defined(changed.at(-1)) ^ 1;
        expect(check(() => verifyVerificationReportCose(changed, pub))).toMatchObject({ reasonCode: 'SIGNATURE_INVALID' });
        expect(check(() => verifyVerificationReportCose(signed, testKey(4).publicKey()))).toMatchObject({
            reasonCode: 'REPORT_SIGNER_UNTRUSTED',
        });
        expect(() => verifyVerificationReportCose(signed, signer)).toThrow('public');
        expect(() => verifyVerificationReportCose(signed.slice(1), pub)).toThrow();
        expect(() => verifyVerificationReportCose(mcbor, pub)).toThrow();
        const headers = CoseHeaders.create(CoseAlgorithms.Ed25519)
            .set(label(HeaderLabel.contentType), cbor.text(REPORT_CONTENT_TYPE + '-other'))
            .set(label(HeaderLabel.keyIdentifier), cbor.bytes(pub.thumbprint()));
        const foreign = CoseSign1.signWithHeaders(mcbor, signer, headers, null, { canonicalizePayload: false }).toBytes();
        expect(check(() => verifyVerificationReportCose(foreign, pub))).toMatchObject({ reasonCode: 'REPORT_SIGNER_UNTRUSTED' });
    });

    it('keeps interruptions distinct from negative findings and excludes only elapsed and creation time from exact replay', () => {
        for (const [limits, reasonCode] of [
            [{ maxDocumentBytes: 1 }, 'DOCUMENT_TOO_LARGE'],
            [{ maxTraceSteps: 1 }, 'RESOURCE_LIMIT_EXCEEDED'],
            [{ maxHashes: 0 }, 'VERIFICATION_BUDGET_EXCEEDED'],
            [{ maxVerificationTimeMs: 0 }, 'VERIFICATION_TIMEOUT'],
        ] as const) {
            const limited = { ...plan, limits };
            const stopped = createVerificationReport(limited, inputs, fixed);
            expect(stopped.decision).toEqual({ result: 'incomplete', reasonCode });
            expect(replayVerificationReport(stopped, limited, inputs, fixed)).toEqual(stopped);
        }
        const options = { signal: { aborted: true } };
        expect(createVerificationReport(plan, inputs, options).decision).toEqual({
            result: 'incomplete',
            reasonCode: 'VERIFICATION_ABORTED',
        });
        expect(check(() => replayVerificationReport(accepted, plan, inputs, options))).toMatchObject({
            incomplete: true,
            reasonCode: 'VERIFICATION_ABORTED',
        });
        let ticks = 0;
        const replay = replayVerificationReport(accepted, plan, inputs, { clock: () => ticks++ });
        expect(replay.usage.elapsedMs).toBeGreaterThan(0);
        const changedUsage = parseVerificationReport(json.replace('"hashes":102', '"hashes":101'));
        expect(() => replayVerificationReport(changedUsage, plan, inputs)).toThrow('not reproduced');
        const later = replayVerificationReport(accepted, plan, inputs, { ...fixed, now: () => CREATED + 60_000 });
        expect(later.createdAt).toBe(CREATED + 60_000);
    });

    it('records when it was created apart from the evaluation time it was asked for, signed and not replayed', () => {
        expect(accepted.createdAt).toBe(CREATED);
        expect(accepted.evaluatedAt).toBe(Date.parse(AT));
        expect(json).toContain(`"createdAt":${String(CREATED)},`);
        expect(verifyVerificationReportCose(signed, pub).report.createdAt).toBe(CREATED);
        const before = Date.now();
        const byWallClock = createVerificationReport(plan, inputs).createdAt;
        expect(byWallClock).toBeGreaterThanOrEqual(before);
        expect(byWallClock).toBeLessThanOrEqual(Date.now());
        expect(() => createVerificationReport(plan, inputs, { now: () => 0.5 })).toThrow('creation time');
        expect(() => createVerificationReport(plan, inputs, { now: () => Number.NaN })).toThrow('creation time');
        expect(check(() => parseVerificationReport(json.replace(`"createdAt":${String(CREATED)},`, '')))).toMatchObject({
            ok: false,
            reasonCode: 'REPORT_INVALID',
        });
    });

    it('confirms by findings the report of another version or other software, not one of other inputs, configuration or decision', () => {
        const findings = { ...fixed, match: 'findings' } as const;
        const foreign = parseVerificationReport(
            json.replace(JSON.stringify(REPORT_SOFTWARE), JSON.stringify({ name: 'ChargyCore.NET', version: '2.1.0' })),
        );
        expect(foreign.software).toEqual({ name: 'ChargyCore.NET', version: '2.1.0' });
        expect(() => replayVerificationReport(foreign, plan, inputs, fixed)).toThrow('not reproduced');
        expect(replayVerificationReport(foreign, plan, inputs, findings)).toEqual(accepted);
        const counted = parseVerificationReport(json.replace('"hashes":102', '"hashes":101').replace('"ES256",', ''));
        expect(() => replayVerificationReport(counted, plan, inputs, fixed)).toThrow('not reproduced');
        expect(replayVerificationReport(counted, plan, inputs, findings).decision).toEqual(accepted.decision);

        const altered = parseVerificationReport(json.replace('"calibrated"', '"full-metrological-chain"'));
        expect(() => replayVerificationReport(altered, plan, inputs, findings)).toThrow('not reproduced');
        expect(() => replayVerificationReport(foreign, { ...plan, evaluatedAt: plan.evaluatedAt + 1 }, inputs, findings)).toThrow(
            'not reproduced',
        );
        expect(() =>
            replayVerificationReport(foreign, { ...plan, policy: { requirePassingCalibration: false } }, inputs, findings),
        ).toThrow('not reproduced');
        expect(() => replayVerificationReport(foreign, plan, [inputs[0], { ...inputs[1], source: 'new' }], findings)).toThrow(
            'not reproduced',
        );
        expect(() =>
            replayVerificationReport(foreign, plan, inputs, { match: 'roughly' } as unknown as { match: 'findings' }),
        ).toThrow('replay match');
    });

    it('charges the same hashes with cold and warm measurement key caches', () => {
        const limited = { ...plan, limits: { maxHashes: accepted.usage.hashes - 1 } };
        for (let run = 0; run < 2; run++) {
            expect(createVerificationReport(limited, inputs, fixed).decision).toEqual({
                result: 'incomplete',
                reasonCode: 'VERIFICATION_BUDGET_EXCEEDED',
            });
            expect(createVerificationReport(plan, inputs, fixed)).toEqual(accepted);
        }
    });

    it('bounds evidence, refuses unconsumed inputs and rejects malformed local settings', () => {
        expect(() => createVerificationReport(plan, [...inputs, inputs[0]])).toThrow('bundle inputs');
        expect(() =>
            createVerificationReport(plan, [{ role: 'network', bytes: new Uint8Array(MAX_EVIDENCE_BYTES + 1) }]),
        ).toThrow('aggregate');
        expect(() => createVerificationReport({ ...plan, evaluatedAt: Number.NaN }, inputs)).toThrow();
        expect(() => createVerificationReport({ ...plan, limits: { maxHashes: -1 } }, inputs)).toThrow();
        const extra = { ...plan, policy: { requirePassingCalibration: true, requireUnknown: false } };
        expect(() => createVerificationReport(extra, inputs)).toThrow('requireUnknown');
        const malformed = createVerificationReport(plan, [inputs[0], { role: 'document', bytes: Uint8Array.of(0xff) }]);
        expect(malformed.decision).toEqual({ result: 'invalid', reasonCode: 'INVALID_JSON' });
    });

    it('binds original JSON and XML documents to a single metrological decision', () => {
        const docs: ReportInput[] = ['PTB-DE-26-M-PTB-0108', 'PTB-DE-26-QS-PTB-0042', 'SAALE-DoC-SM-3-2026-01'].map(file => ({
            role: 'document',
            bytes: bytes(readText('published/' + file + '.json')),
        }));
        const all = [inputs[0], ...docs, inputs[1]];
        const full = createVerificationReport(plan, all, fixed);
        expect(full.decision).toMatchObject({ result: 'valid', finding: { complianceLevel: 'full-metrological-chain' } });
        const reordered = [inputs[0], ...docs.reverse(), inputs[1]];
        expect(() => replayVerificationReport(full, plan, reordered)).toThrow('not reproduced');
        const altered = bytes(readText('published/EM-LAB-DCC-2026-0815.xml').replace('>-0.21<', '>-0.12<'));
        expect(createVerificationReport(plan, [inputs[0], { role: 'ptb-xml', bytes: altered }]).decision).toEqual({
            result: 'invalid',
            reasonCode: 'SIGNATURE_INVALID',
        });
    });

    it('replays session evidence at charging start with independently pinned authority and witnesses', () => {
        const source = readText('driver/evidence-DE_GEF_E1_1.json');
        const evidence = JSON.parse(source) as { trustAnchor: string; EVSEId: string; chargingStarted: string };
        const witnesses = bytes(readText('trusted/witnesses.json'));
        const request = {
            profile: 'session-evidence',
            target: { evseId: evidence.EVSEId },
            evaluatedAt: Date.parse(AT),
            authoritySha256: sha(evidence.trustAnchor),
            policy: { witnessesSha256: sha(witnesses), requiredWitnesses: 2 },
        } as const;
        const files: ReportInput[] = [
            { role: 'session-evidence', bytes: bytes(source) },
            { role: 'witnesses', bytes: witnesses },
        ];
        const report = createVerificationReport(request, files, { evidence: 'full', ...fixed });
        expect(report.timeBasis).toBe('charging-start');
        expect(report.decision).toMatchObject({
            result: 'valid',
            finding: { chargingStarted: Date.parse(evidence.chargingStarted), checkpoints: 2 },
        });
        expect(replayVerificationReport(report, request, undefined, fixed)).toEqual(report);
        for (const other of [
            { ...request, authoritySha256: sha('other') },
            { ...request, policy: { ...request.policy, witnessesSha256: sha('other') } },
        ]) {
            expect(createVerificationReport(other, files).decision).toEqual({ result: 'invalid', reasonCode: 'TRUST_MISMATCH' });
            expect(() => replayVerificationReport(report, other)).toThrow('not reproduced');
        }
        expect(createVerificationReport({ ...request, target: { evseId: 'DE*GEF*E2*1' } }, files).decision).toEqual({
            result: 'invalid',
            reasonCode: 'STATION_SELECTION_INVALID',
        });
    });
});

describe('Historical verification report', () => {
    const load = (file: string): string => readFileSync(new URL('./vectors/composite/' + file, import.meta.url), 'utf8');
    const policy = JSON.parse(load('policy.json')) as {
        trustAnchor: string;
        trustedIdentityKeyIds: string[];
        historical: { trustedWitnessesJSON: string };
    };
    const manifest = JSON.parse(load('manifest.json')) as {
        evaluatedAt: string;
        measurementTimes: [string, string];
        vectors: { file: string; algorithm: string; canonicalId: string }[];
    };
    const vector = defined(manifest.vectors.find(entry => entry.algorithm === 'MLDSA65-ECDSA-P384-SHA512'));
    const session = load(vector.file);
    const witnesses = bytes(policy.historical.trustedWitnessesJSON);
    const authority = bytes(policy.trustAnchor);
    const request = {
        profile: 'historical-meter',
        evaluatedAt: Date.parse(manifest.evaluatedAt),
        authoritySha256: sha(authority),
        target: {
            evseId: 'DE*POI*E1*1',
            meterSerialNumber: 'CHARGY-POI-METER-001',
            meterId: 'DE*POI*M1',
            keyFormat: 'spki-der',
            signatureMethod: 'OCMF',
            keyId: vector.canonicalId,
            keyAlgorithm: vector.algorithm,
            measurementTimes: manifest.measurementTimes.map(Date.parse),
        },
        policy: {
            trustedIdentityKeyIds: policy.trustedIdentityKeyIds,
            requiredWitnesses: 1,
            requirePublication: true,
            witnessesSha256: sha(witnesses),
        },
    } satisfies VerificationReportPlan;
    const files = [
        { role: 'trust-anchor', bytes: authority },
        { role: 'session', bytes: bytes(session) },
        { role: 'witnesses', bytes: witnesses },
    ] as const;

    it('replays both witnessed readings from the container and detached historical inputs', () => {
        const report = createVerificationReport(request, files, fixed);
        expect(report.decision).toMatchObject({
            result: 'valid',
            finding: {
                keyIds: [vector.canonicalId, vector.canonicalId],
                keyAlgorithms: [vector.algorithm, vector.algorithm],
                independentTime: 'not-proven',
                latestVersion: 'not-proven',
                publicationRequired: true,
            },
        });
        expect(report.usage.meterCandidates).toBe(2);
        expect(report.timeBasis).toBe('signed-measurement-timestamps');
        expect(serializeVerificationReport(report)).not.toContain(request.target.meterSerialNumber);
        const imported = verifyVerificationReportCose(signVerificationReportCose(report, signer), pub).report;
        expect(replayVerificationReport(imported, request, files, fixed)).toEqual(report);
        const poi = (
            JSON.parse(session) as {
                poiEvidence: { bootstrap: { keyStatement: { keyStatement: unknown } }; historicalEvidence: unknown };
            }
        ).poiEvidence;
        const split = createVerificationReport(
            request,
            [
                files[0],
                { role: 'key-statement', bytes: bytes(JSON.stringify(poi.bootstrap.keyStatement.keyStatement)) },
                { role: 'historical-evidence', bytes: bytes(JSON.stringify(poi.historicalEvidence)) },
                files[2],
            ],
            fixed,
        );
        expect(split.decision).toEqual(report.decision);
        expect(split.inputsSha256).not.toBe(report.inputsSha256);
    });

    it('distinguishes a compromised meter at the second reading from a later revocation', () => {
        const cutoff = Date.parse(manifest.measurementTimes[1]);
        const withCutoff = (invalidFrom: number): VerificationReportPlan => ({
            ...request,
            policy: { ...request.policy, revocations: [{ keyId: vector.canonicalId, invalidFrom }] },
        });
        const refused = createVerificationReport(withCutoff(cutoff), files, fixed);
        expect(refused.decision).toEqual({ result: 'invalid', reasonCode: 'METER_KEY_REVOKED' });
        expect(refused.steps.at(-1)).toMatchObject({ id: 'meter.history', reasonCode: 'METER_KEY_REVOKED' });
        expect(createVerificationReport(withCutoff(cutoff + 1), files).decision.result).toBe('valid');
        expect(() => replayVerificationReport(refused, withCutoff(cutoff + 1), files)).toThrow('not reproduced');
        expect(() =>
            createVerificationReport({ ...request, policy: { ...request.policy, trustedIdentityKeyIds: [] } }, files),
        ).toThrow();
    });
});
