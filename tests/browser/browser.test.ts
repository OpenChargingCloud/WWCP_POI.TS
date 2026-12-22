import { describe, expect, test } from 'vitest';

import { AT } from '../at.ts';
import { knownTimeZone, offsetFor } from '../../src/network/timeZones.ts';
import { readJSON, readText } from './vectors.ts';

import { POIClient, compactObservedVersions, restoreObservedVersions, trustPolicyId } from '../../src/index.ts';
import {
    createVerificationReport,
    encodeVerificationReportToMcbor,
    decodeVerificationReportMcbor,
    replayVerificationReport,
    type ReportInput,
} from '../../src/index.ts';
import {
    check,
    VerificationBudget,
    VerificationTrace,
    fromBase64,
    hash,
    toHex,
    parseJSON,
    parseMeasurementPublicKey,
    ChargingStationProof,
    RoamingNetworkOperator,
    TrustContext,
    TrustAnchor,
    parseEvidence,
    parseTrustedWitnesses,
    verifyChargingStation,
    verifyEvidence,
    verifyPriceStatements,
    verifyVersion,
} from '../../src/index.ts';

// The library in a real browser, Chromium without a window through Playwright, as an EV driver's app runs it: the
// cryptography of the @noble family and the CBOR of MetrologicalCBOR.TS, without Buffer, WebCrypto or node:* modules.

describe('The library in Chromium', () => {
    test('uses the pinned region names, aliases and DST transitions', () => {
        expect(knownTimeZone('Asia/KOLKATA')).toBe(false);
        expect(offsetFor('Asia/Calcutta')(Date.UTC(2026, 0))).toBe(330);
        const berlin = offsetFor('Europe/Berlin');
        const instant = Date.UTC(2026, 2, 29, 1);
        expect([berlin(instant - 1), berlin(instant)]).toEqual([60, 120]);
    });

    test('runs in a browser, where there is neither Buffer nor process', () => {
        expect('window' in globalThis).toBe(true);
        expect('Buffer' in globalThis).toBe(false);
        expect('process' in globalThis).toBe(false);
    });

    test('replays a witnessed session from embedded mCBOR evidence in Chromium', () => {
        const encode = (text: string): Uint8Array => new TextEncoder().encode(text);
        const digest = (data: Uint8Array): string => toHex(hash('sha256', data));
        const source = readText('driver/evidence-DE_GEF_E1_1.json');
        const { evseId, trustAnchor } = parseEvidence(parseJSON(source));
        const witnesses = encode(readText('trusted/witnesses.json'));
        const plan = {
            profile: 'session-evidence',
            target: { evseId },
            evaluatedAt: Date.parse(AT),
            authoritySha256: digest(encode(trustAnchor)),
            policy: { requiredWitnesses: 2, witnessesSha256: digest(witnesses) },
        } as const;
        const inputs: ReportInput[] = [
            { role: 'session-evidence', bytes: encode(source) },
            { role: 'witnesses', bytes: witnesses },
        ];
        const report = createVerificationReport(plan, inputs, { evidence: 'full' });
        const restored = decodeVerificationReportMcbor(encodeVerificationReportToMcbor(report));
        expect(replayVerificationReport(restored, plan).decision).toMatchObject({ result: 'valid', finding: { checkpoints: 2 } });
    });

    test('compares independent HTTP origins and reloads the pinned journal in Chromium', async () => {
        const qa = TrustAnchor.parse(readText('published/QA-trustAnchor-mldsa.txt'));
        const urls = ['https://a.example/RNs/QA', 'https://b.example/RNs/QA', 'https://c.example/RNs/QA'];
        const anchor = TrustAnchor.create(qa.id, urls, qa.keys, qa.minConsensus);
        const client = new POIClient(anchor, {
            budget: { maxRequests: 5 },
            fetch: async (url, init): Promise<Response> => {
                expect(init?.redirect).toBe('error');
                const body = readText(
                    url.endsWith('/proof')
                        ? 'proofs/QA-proof-station-DE_GEF_S1.json'
                        : 'published/QA-epoch-2-checkpoint-0-priceStatements.json',
                );
                const response = new Response(body, { headers: { 'content-type': 'application/json' } });
                if (url.startsWith('https://b.')) Object.defineProperty(response, 'redirected', { value: true });
                return Promise.resolve(response);
            },
        });
        const result = await client.compareChargingStation({ evseId: 'DE*GEF*E1*1' }, { at: AT });
        expect(result.supporting).toEqual([urls[0], urls[2]]);
        expect(result.failures[0]?.error).toMatch(/Redirected/);
        expect(result.status).toBe('agreed');
        const scope = trustPolicyId(anchor);
        const archive = compactObservedVersions(result.state, scope);
        expect(restoreObservedVersions(archive.manifest, scope, archive.sha256, id => archive.originals.get(id))).toEqual(
            result.state,
        );
    });

    test('shares an operation budget in Chromium and releases it after interruption', () => {
        const budget = new VerificationBudget({ limits: { maxHashes: 1 } });
        expect(check(() => budget.run(() => hash('sha256', hash('sha256', new Uint8Array()))))).toMatchObject({
            ok: false,
            incomplete: true,
            reasonCode: 'VERIFICATION_BUDGET_EXCEEDED',
        });
        expect(budget.usage.hashes).toBe(1);
        expect(hash('sha256', new Uint8Array())).toHaveLength(32);
    });

    test('preserves every composite SPKI and fingerprint in Chromium', () => {
        const files = import.meta.glob<string>('../vectors/composite/*.chargy', {
            query: '?raw',
            import: 'default',
            eager: true,
        });
        expect(Object.keys(files)).toHaveLength(5);
        for (const [file, text] of Object.entries(files)) {
            const { publicKey } = parseJSON(text) as { publicKey: string };
            const id = toHex(hash('sha256', fromBase64(publicKey)));
            const parsed = parseMeasurementPublicKey({ '@id': id, key: publicKey }, 'spki-der');
            expect(file.endsWith('/' + parsed.algorithm + '.chargy')).toBe(true);
            expect(parsed.canonicalId).toBe(id);
            expect(parsed.value).toBe(publicKey);
        }
    });

    test('checks QA from its trust anchor: the key statement, the signatures of the commit, its JSON, CBOR and effective tree ETags', () => {
        // QA as example A1 left it, revision 2: AlphaOrg, BetaOrg and GammaOrg hold the keys of OCC.
        const version = verifyVersion(
            TrustAnchor.parse(readText('published/QA-trustAnchor.txt')),
            readJSON('published/QA-revision2.json'),
            readJSON('published/QA-revision2-commit.json'),
            AT,
        );

        expect(version.commit.revision).toBe(2);
        expect(version.signedBy).toEqual(['AlphaOrg', 'BetaOrg', 'GammaOrg']);
        expect(version.warnings).toEqual([]);
    });

    test('checks the proof of a charging station of epoch 2 and the price of its EVSE: ML-DSA and SHA-256 trees', () => {
        const station = verifyChargingStation(
            TrustAnchor.parse(readText('published/QA-trustAnchor-mldsa.txt')),
            readJSON('proofs/QA-proof-station-DE_GEF_S1.json'),
            { at: AT },
        );
        const prices = verifyPriceStatements(station, readJSON('published/QA-epoch-2-checkpoint-0-priceStatements.json'), {
            at: AT,
        });

        expect(station.attestedBy).toEqual(['AlphaOrg', 'BetaOrg', 'GammaOrg']);
        expect(station.chargingStation['@id']).toBe('DE*GEF*S1');
        expect(station.manufacturer?.model?.['@id']).toBe('GD-DC300');
        expect(station.warnings).toEqual([]);
        expect(prices.get('EVSE:DE*GEF*E1*1')?.statement.algorithm).toBe('ML-DSA-65');
    });

    test('uses locally authorized trust contexts in the browser', () => {
        const anchor = TrustAnchor.parse(readText('published/QA-trustAnchor-mldsa.txt'));
        const proof = ChargingStationProof.parse(readJSON('proofs/QA-proof-station-DE_GEF_S1.json'));
        const statement = RoamingNetworkOperator.parse(proof.roamingNetwork['operator'], anchor.id).keyStatement;
        if (statement === undefined) throw new Error('Missing key statement');
        const trace = new VerificationTrace();
        const unknown = TrustContext.evaluate(anchor, statement, { trustedIdentityKeyIds: [], at: AT }, trace);
        expect(trace.steps[0]).toMatchObject({ id: 'trust.evaluate', result: 'invalid', reasonCode: 'TRUST_QUORUM_NOT_REACHED' });
        expect(unknown.signatures).toBe('valid');
        expect(unknown.quorum).toBe('invalid');
        expect(unknown.context).toBeUndefined();
        const context = TrustContext.create(anchor, statement, { trustedIdentityKeyIds: anchor.keys, at: AT });
        expect(verifyChargingStation(context, proof).chargingStation['@id']).toBe('DE*GEF*S1');
    });

    test('checks the evidence of a session months later, against the checkpoints its witnesses signed', () => {
        const verified = verifyEvidence(parseEvidence(readJSON('driver/evidence-DE_GEF_E1_1.json')), {
            witnesses: parseTrustedWitnesses(readJSON('trusted/witnesses.json')),
            requiredWitnesses: 2,
        });

        expect(
            verified.checkpoints.map(
                ({ checkpoint, signatures }) =>
                    `checkpoint ${checkpoint.sequence}, witnessed by ${signatures.witnessedBy.join(', ')}`,
            ),
        ).toEqual([
            'checkpoint 4, witnessed by calibration.example, association.example',
            'checkpoint 5, witnessed by calibration.example, association.example',
        ]);
        expect(verified.prices.get('EVSE:DE*GEF*E1*1')?.statement.sequence).toBe(2);
    });
});
