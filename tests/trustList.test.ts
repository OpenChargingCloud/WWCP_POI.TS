import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { without } from '../src/json/value.ts';

import {
    KeyUsages,
    POIClient,
    POIPublicKey,
    TRUST_LIST_CONTEXT,
    TRUST_LIST_CURATOR_ANCHOR_CONTEXT,
    TrustAnchor,
    TrustList,
    TrustListCuratorAnchor,
    applyTrustListSelection,
    canonicalJSON,
    canonicalJSONBytes,
    reviewTrustList,
    verifyTrustList,
    type JSONObject,
} from '../src/index.ts';

function makeEdKey(seedByte: number): { id: string; cose: string; seed: string } {
    const seedBuf = Buffer.alloc(32, seedByte);
    const pkcs8 = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seedBuf]);
    const priv = createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' });
    const spki = createPublicKey(priv).export({ format: 'der', type: 'spki' });
    const rawPub = spki.subarray(spki.length - 32);
    const coseBuf = Buffer.concat([Buffer.from('a301012006215820', 'hex'), rawPub]);
    return {
        id: createHash('sha256').update(coseBuf).digest('hex'),
        cose: coseBuf.toString('base64'),
        seed: seedBuf.toString('hex'),
    };
}

function signEd25519(seedHex: string, message: Uint8Array): string {
    const pkcs8 = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(seedHex, 'hex')]);
    const priv = createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' });
    return sign(null, message, priv).toString('base64');
}

const CUR_A = makeEdKey(0x11);
const CUR_B = makeEdKey(0x22);
const RNO_1 = makeEdKey(0x33);
const WIT_CP = makeEdKey(0x44);
const WIT_PB = makeEdKey(0x55);

describe('Signed trust and witness discovery lists and review-before-trust import (13.4)', () => {
    it('verifies 2-of-2 curator quorums, enforces anti-rollback & anti-Sybil rules, diffs warnings and fetches via POIClient.trustList', async () => {
        const curKeyA = POIPublicKey.parse({ '@id': CUR_A.id, key: CUR_A.cose, holder: 'Authority-A' });
        const curKeyB = POIPublicKey.parse({ '@id': CUR_B.id, key: CUR_B.cose, holder: 'Authority-B' });
        const orderedCurKeys = [curKeyA, curKeyB].sort((a, b) => (a.id < b.id ? -1 : 1));

        const curator = TrustListCuratorAnchor.parse({
            '@context': TRUST_LIST_CURATOR_ANCHOR_CONTEXT,
            issuerId: 'DE-NAP',
            urls: ['https://backup.nap.example.de/poi/trustLists/DE-NAP', 'https://nap.example.de/poi/trustLists/DE-NAP'],
            holders: [[CUR_A.id], [CUR_B.id]],
            minConsensus: 2,
            name: { en: 'German National Access Point' },
        });
        expect(curator.fingerprint).toMatch(/^[0-9a-f]{64}$/u);

        const rn1Anchor = TrustAnchor.create('rn1', ['https://hub.example.org/poi/RNs/rn1'], [[RNO_1.id]], 1, {
            en: 'Example Network',
        });

        const witCpKey = POIPublicKey.parse({ '@id': WIT_CP.id, key: WIT_CP.cose });
        const witPubKey = POIPublicKey.parse({ '@id': WIT_PB.id, key: WIT_PB.cose, usages: [KeyUsages.WitnessPublications] });

        const contentV0: JSONObject = {
            '@context': TRUST_LIST_CONTEXT,
            issuer: {
                id: 'DE-NAP',
                name: { en: 'German National Access Point' },
                url: 'https://nap.example.de/poi/trustLists/DE-NAP',
                minConsensus: 2,
                identityKeys: orderedCurKeys.map(k => without(k.json, '@context')),
            },
            sequence: 0,
            signedAt: '2026-10-17T12:00:00.000Z',
            validUntil: '2026-11-17T12:00:00.000Z',
            networks: [
                {
                    trustAnchor: without(rn1Anchor.toJSON(), '@context'),
                    operatorId: 'DE*RNO',
                    jurisdictions: ['AUT', 'DEU'],
                },
            ],
            witnesses: [
                {
                    id: 'WITNESS-1',
                    organization: 'PTB Metrology Witness',
                    networks: ['rn1'],
                    checkpointKeys: [without(witCpKey.json, '@context')],
                    publicationKeys: [without(witPubKey.json, '@context')],
                    clockErrorMs: 1500,
                    notBefore: '2026-01-01T00:00:00.000Z',
                    notAfter: '2028-01-01T00:00:00.000Z',
                    journalURL: 'https://witness1.example.org/poi/witness/journal',
                    receiptEndpoints: ['https://witness1.example.org/poi/witness/pricePublicationReceipts'],
                },
            ],
        };

        const makeSig = (body: JSONObject, k: { id: string; seed: string }): JSONObject => ({
            algorithm: 'Ed25519',
            keyId: k.id,
            value: signEd25519(k.seed, canonicalJSONBytes({ ...body, algorithm: 'Ed25519', keyId: k.id })),
        });

        // 1-of-2 signature fails quorum:
        expect(() =>
            verifyTrustList({ ...contentV0, signatures: [makeSig(contentV0, CUR_A)] }, curator, {
                at: '2026-10-17T12:05:00.000Z',
            }),
        ).toThrow('requiring 2');

        // 2-of-2 verifies:
        const signedV0: JSONObject = {
            ...contentV0,
            signatures: [makeSig(contentV0, CUR_A), makeSig(contentV0, CUR_B)],
        };
        const verifiedV0 = verifyTrustList(signedV0, curator, { at: '2026-10-17T12:05:00.000Z' });
        expect(verifiedV0.signedByHolderIndices).toEqual([0, 1]);

        // Sequence 1 succession & anti-rollback:
        const contentV1: JSONObject = {
            ...contentV0,
            sequence: 1,
            previous: verifiedV0.listDigest,
            signedAt: '2026-10-17T13:00:00.000Z',
            validUntil: '2026-11-18T13:00:00.000Z',
        };
        const signedV1: JSONObject = {
            ...contentV1,
            signatures: [makeSig(contentV1, CUR_A), makeSig(contentV1, CUR_B)],
        };
        const parsedV1 = TrustList.parse(signedV1);
        const verifiedV1 = verifyTrustList(parsedV1, curator, {
            at: '2026-10-17T13:05:00.000Z',
            previous: verifiedV0.list.chainState,
        });
        expect(verifiedV1.list.sequence).toBe(1);

        expect(() =>
            verifyTrustList(signedV0, curator, {
                at: '2026-10-17T13:05:00.000Z',
                previous: parsedV1.chainState,
            }),
        ).toThrow('previous sequence');

        // Review-before-trust: empty selection imports nothing!
        const review = reviewTrustList(verifiedV1);
        expect(review.networks[0]?.diffStatus).toBe('new');
        expect(review.witnesses[0]?.diffStatus).toBe('new');

        const emptySel = applyTrustListSelection(review);
        expect(emptySel.trustAnchors.size).toBe(0);
        expect(emptySel.witnesses.length).toBe(0);

        // Explicit selection materializes TrustAnchor, TrustedWitness & WitnessPublicationPolicy:
        const selected = applyTrustListSelection(review, {
            approvedNetworkIds: ['rn1'],
            approvedWitnessIds: ['WITNESS-1'],
        });
        expect(selected.trustAnchors.get('rn1')?.id).toBe('rn1');
        expect(selected.checkpointWitnessesFor('rn1').length).toBe(1);
        expect(selected.publicationPolicyFor('rn1', 1).witnesses.length).toBe(1);

        // Organization conflict warning against existing local witness state:
        const conflictReview = reviewTrustList(verifiedV1, {
            localWitnesses: [{ id: 'OTHER-WIT', organization: 'Other Org', keyIds: [WIT_PB.id] }],
        });
        expect(conflictReview.witnesses[0]?.diffStatus).toBe('organization-conflict-warning');
        expect(() => applyTrustListSelection(conflictReview, { approvedWitnessIds: ['WITNESS-1'] })).toThrow(
            'organization-conflict-warning',
        );
        expect(
            applyTrustListSelection(conflictReview, { approvedWitnessIds: ['WITNESS-1'], allowWarnings: true }).witnesses.length,
        ).toBe(1);

        // POIClient.trustList fails over across curator URLs when the first returns 503:
        const checked = await POIClient.trustList(curator, {
            at: '2026-10-17T13:05:00.000Z',
            previous: verifiedV0.list.chainState,
            fetch: async (url: string): Promise<{ ok: boolean; status: number; text(): Promise<string> }> => {
                await Promise.resolve();
                if (url.includes('backup.')) {
                    return {
                        ok: false,
                        status: 503,
                        text: async (): Promise<string> => {
                            await Promise.resolve();
                            return 'unavailable';
                        },
                    };
                }
                return {
                    ok: true,
                    status: 200,
                    text: async (): Promise<string> => {
                        await Promise.resolve();
                        return canonicalJSON(signedV1);
                    },
                };
            },
        });
        expect(checked.verified.listDigest).toBe(verifiedV1.listDigest);
        expect(checked.source).toBe('https://nap.example.de/poi/trustLists/DE-NAP');
        const bytes = new TextEncoder().encode('  ' + canonicalJSON(signedV1));
        const retained = await POIClient.trustList(curator, {
            at: '2026-10-17T13:05:00.000Z',
            previous: verifiedV0.list.chainState,
            retainOriginalBytes: true,
            fetch: async () => Promise.resolve(new Response(bytes)),
        });
        expect(retained.originalBytes?.trustList).toEqual(bytes);
        expect(retained.verified.listDigest).toBe(verifiedV1.listDigest);
    });
});
