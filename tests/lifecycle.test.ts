import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';

import { CoseAlgorithms, CoseKey, mldsaSign } from '@vanaheimr/cose';
import { describe, expect, it } from 'vitest';

import { without } from '../src/json/value.ts';

// What builds proofs and evidence, and the bytes to sign, are not public (src/index.ts): taken from their modules.
import { buildAbsenceProof } from '../src/verifier/absenceProof.ts';
import { buildCheckpointEvidenceContent, checkpointEvidenceSigningBytes } from '../src/verifier/checkpointEvidenceRecord.ts';
import { epochRecoverySurvivingHolderSigningBytes, epochRecoveryWitnessSigningBytes } from '../src/verifier/epochRecovery.ts';

import {
    check,
    ARCHIVE_SEGMENT_CONTEXT,
    ARCHIVE_SEGMENT_INFO_CONTEXT,
    CHECKPOINT_CONTEXT,
    CHECKPOINT_EVIDENCE_DEFAULT_ACCEPTED_ALGORITHMS,
    CHECKPOINT_EVIDENCE_RECORD_CONTEXT,
    CHECKPOINT_SIGNATURE_CONTEXT,
    COMMIT_CONTEXT,
    Commit,
    EPOCH_RECOVERY_CONTEXT,
    Decimal,
    EpochProfiles,
    EpochRecovery,
    History,
    KEY_STATEMENT_CONTEXT,
    KeyStatement,
    KeyUsages,
    POIClient,
    POIPublicKey,
    PRICE_STATEMENT_CONTEXT,
    PriceStatement,
    ROAMING_NETWORK_CONTEXT,
    SIGNING_KEY_CERTIFICATE_CONTEXT,
    STATUS_STATEMENT_CONTEXT,
    StatusStatement,
    SignatureRoles,
    TrustAnchor,
    TrustContext,
    canonicalJSON,
    canonicalJSONBytes,
    changeSetIdentification,
    clone,
    etagToJSON,
    leafHash,
    merkleRootOfLeafHashes,
    merkleTreeHeadToJSON,
    priceStatementsRoot,
    redactArchiveSegment,
    RoamingNetwork,
    statusStatementsRoot,
    verifyAbsenceProof,
    verifyAbsenceProofAgainstETag,
    verifyArchiveSegment,
    verifyTrustedArchiveSegment,
    VerificationBudget,
    VerificationTrace,
    verifyCheckpointEvidenceRecord,
    verifyEpochRecovery,
    type ETag,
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

interface MLDSAKey {
    readonly key: POIPublicKey;
    readonly sign: (message: Uint8Array) => string;
}

/** An ML-DSA-65 key of the given seed byte, valid for signing as a party, and how it signs. */
function mldsaKey(seedByte: number): MLDSAKey {
    const seed = new Uint8Array(32).fill(seedByte);
    const bytes = CoseKey.fromAkpSeed(CoseAlgorithms.MLDSA65, seed).publicKey().toBytes();
    return {
        key: POIPublicKey.parse({
            '@id': createHash('sha256').update(bytes).digest('hex'),
            key: Buffer.from(bytes).toString('base64'),
            notAfter: KEY_EXP,
        }),
        sign: message => Buffer.from(mldsaSign('ML-DSA-65', message, seed)).toString('base64'),
    };
}

/** Evidence records naming a post-quantum algorithm, verified by a verifier that accepts Ed25519 explicitly (14.13). */
const CLASSICAL = { acceptedAlgorithms: ['Ed25519'] } as const;

function shaHex(alg: 'sha256' | 'sha384' | 'sha512', bytes: Uint8Array): string {
    return createHash(alg).update(bytes).digest('hex');
}

function signKeyStatement(params: {
    rnId: string;
    rnoId: string;
    keys: readonly POIPublicKey[];
    minCons: number;
    signedAt: string;
    validUntil: string;
    signers: readonly { id: string; seed: string }[];
}): JSONObject {
    const orderedKeys = [...params.keys].sort((a, b) => (a.id < b.id ? -1 : 1));
    const content: JSONObject = {
        '@context': KEY_STATEMENT_CONTEXT,
        roamingNetworkId: params.rnId,
        roamingNetworkOperatorId: params.rnoId,
        identityKeys: orderedKeys.map(k => without(k.json, '@context')),
        minConsensus: params.minCons,
        signedAt: params.signedAt,
        validUntil: params.validUntil,
    };
    const signatures = params.signers.map(s => ({
        algorithm: 'Ed25519',
        keyId: s.id,
        value: signEd25519(s.seed, canonicalJSONBytes({ ...content, algorithm: 'Ed25519', keyId: s.id })),
    }));
    return { ...without(content, '@context'), signatures };
}

function signSigningCert(params: {
    rnoId: string;
    signingKey: POIPublicKey;
    signedAt: string;
    signerId: string;
    signerSeed: string;
}): JSONObject {
    const content: JSONObject = {
        '@context': SIGNING_KEY_CERTIFICATE_CONTEXT,
        roamingNetworkOperatorId: params.rnoId,
        signingKey: without(params.signingKey.json, '@context'),
        signedAt: params.signedAt,
        algorithm: 'Ed25519',
        keyId: params.signerId,
    };
    return {
        ...without(content, '@context'),
        value: signEd25519(params.signerSeed, canonicalJSONBytes(content)),
    };
}

const T0 = '2026-08-01T12:00:00.000Z';
const T0_EXP = '2026-09-01T12:00:00.000Z';
const KEY_EXP = '2027-08-01T12:00:00.000Z';

const ALPHA_ID1 = makeEdKey(0x21);
const ALPHA_ID2 = makeEdKey(0x22);
const BETA_ID1 = makeEdKey(0x23);
const ALPHA_SIG = makeEdKey(0x24);
const BETA_SIG = makeEdKey(0x25);
const GEF_SIG = makeEdKey(0x26);
const WIT_1 = makeEdKey(0x27);
const WIT_2 = makeEdKey(0x28);
const GAMMA_ID1 = makeEdKey(0x29);
const GAMMA_SIG = makeEdKey(0x2a);

function buildSampleNetwork(operatorObj: JSONObject, gefSigningKey: POIPublicKey): RoamingNetwork {
    return RoamingNetwork.parse({
        '@context': ROAMING_NETWORK_CONTEXT,
        '@id': 'rn1',
        name: { en: 'Lifecycle Test Network' },
        created: '2026-01-01T00:00:00.000Z',
        lastChange: T0,
        treeHashAlgorithms: ['sha256'],
        operator: operatorObj,
        chargingStationOperators: [
            {
                '@id': 'DE*GEF',
                name: { en: 'GEF Operator' },
                created: '2026-01-01T00:00:00.000Z',
                lastChange: T0,
                signingKeys: [without(gefSigningKey.json, '@context')],
                chargingTariffs: [
                    {
                        '@id': 'DE*GEF*T1',
                        created: '2026-01-01T00:00:00.000Z',
                        lastChange: T0,
                        currency: 'EUR',
                        elements: [{ priceComponents: [{ type: 'ENERGY', price: Decimal.parse('0.40'), stepSize: 1 }] }],
                    },
                ],
                chargingPools: [
                    {
                        '@id': 'DE*GEF*P1',
                        name: { en: 'Pool 1' },
                        created: '2026-01-01T00:00:00.000Z',
                        lastChange: T0,
                        chargingStations: [
                            {
                                '@id': 'DE*GEF*S1',
                                created: '2026-01-01T00:00:00.000Z',
                                lastChange: T0,
                                EVSEs: [
                                    {
                                        '@id': 'DE*GEF*E1*1',
                                        created: '2026-01-01T00:00:00.000Z',
                                        lastChange: T0,
                                        chargingTariffIds: ['DE*GEF*T1'],
                                        chargingConnectors: [{ '@id': '1', type: 'IEC_62196_T2_COMBO', format: 'CABLE' }],
                                    },
                                    {
                                        '@id': 'DE*GEF*E1*3',
                                        created: '2026-01-01T00:00:00.000Z',
                                        lastChange: T0,
                                        chargingTariffIds: ['DE*GEF*T1'],
                                        chargingConnectors: [{ '@id': '1', type: 'IEC_62196_T2_COMBO', format: 'CABLE' }],
                                    },
                                ],
                            },
                            {
                                '@id': 'DE*GEF*S2',
                                created: '2026-01-01T00:00:00.000Z',
                                lastChange: T0,
                                EVSEs: [
                                    {
                                        '@id': 'DE*GEF*E2*1',
                                        created: '2026-01-01T00:00:00.000Z',
                                        lastChange: T0,
                                        chargingTariffIds: ['DE*GEF*T1'],
                                        chargingConnectors: [{ '@id': '1', type: 'IEC_62196_T2_COMBO', format: 'CABLE' }],
                                    },
                                ],
                            },
                        ],
                    },
                ],
            },
        ],
    });
}

describe('Retention across compaction, erasure and epochs (SPECIFICATION.md 8.4, 8.6, 10.6, 14.12-14.14)', () => {
    it('retains keyStatements across snapshots & epochs and verifies general proofs of absence', async () => {
        const alphaId1 = POIPublicKey.parse({ '@id': ALPHA_ID1.id, key: ALPHA_ID1.cose, holder: 'Alpha', notAfter: KEY_EXP });
        const alphaId2 = POIPublicKey.parse({ '@id': ALPHA_ID2.id, key: ALPHA_ID2.cose, holder: 'Alpha', notAfter: KEY_EXP });
        const alphaSig = POIPublicKey.parse({
            '@id': ALPHA_SIG.id,
            key: ALPHA_SIG.cose,
            holder: 'Alpha',
            usages: [KeyUsages.Party],
            notAfter: KEY_EXP,
        });
        const gefSig = POIPublicKey.parse({
            '@id': GEF_SIG.id,
            key: GEF_SIG.cose,
            usages: [KeyUsages.PriceStatements, KeyUsages.StatusStatements],
            notAfter: KEY_EXP,
        });

        const ks1Json = signKeyStatement({
            rnId: 'rn1',
            rnoId: 'rn1-RNO',
            keys: [alphaId1],
            minCons: 1,
            signedAt: '2026-08-01T11:50:00.000Z',
            validUntil: T0_EXP,
            signers: [ALPHA_ID1],
        });
        const ks2Json = signKeyStatement({
            rnId: 'rn1',
            rnoId: 'rn1-RNO',
            keys: [alphaId2],
            minCons: 1,
            signedAt: T0,
            validUntil: T0_EXP,
            signers: [ALPHA_ID1, ALPHA_ID2],
        });
        const cert2 = signSigningCert({
            rnoId: 'rn1-RNO',
            signingKey: alphaSig,
            signedAt: T0,
            signerId: ALPHA_ID2.id,
            signerSeed: ALPHA_ID2.seed,
        });

        const net = buildSampleNetwork(
            {
                '@id': 'rn1-RNO',
                name: { en: 'Operator' },
                created: '2026-01-01T00:00:00.000Z',
                lastChange: T0,
                identityKeys: [without(alphaId2.json, '@context')],
                keyStatement: ks2Json,
                signingKeyCertificates: [cert2],
            },
            gefSig,
        );

        const etags = net.eTags().map((e: ETag) => etagToJSON(e, 'hex'));
        const genesisUnsigned: JSONObject = {
            '@context': COMMIT_CONTEXT,
            roamingNetworkId: 'rn1',
            revision: 0,
            eTags: etags,
        };
        const genesisId = shaHex('sha256', canonicalJSONBytes(genesisUnsigned));
        const genesisJson: JSONObject = { '@id': genesisId, ...genesisUnsigned };

        // Snapshot carrying retained historical ks1 + head ks2
        const history = History.fromSnapshot(
            {
                commit: genesisJson,
                roamingNetwork: net.content,
                keyStatements: [{ '@context': KEY_STATEMENT_CONTEXT, ...ks1Json }],
            },
            { unanchored: true },
        );

        expect(history.keyStatements()).toHaveLength(2);
        const chainVerified = KeyStatement.verifyChain(history.keyStatements(), [[alphaId1.id]], {
            at: Date.parse('2026-08-01T12:10:00.000Z'),
        });
        expect(chainVerified.holderOf.has(alphaId2.id)).toBe(true);

        // Close epoch 1 and carry retained keyStatements into epoch 2!
        const finalCpLeaf = leafHash('sha256', canonicalJSONBytes({ commitId: genesisId, eTags: etags, revision: 0 }));
        const finalCpContent: JSONObject = {
            '@context': CHECKPOINT_CONTEXT,
            roamingNetworkId: 'rn1',
            epoch: 1,
            sequence: 0,
            commitId: genesisId,
            revision: 0,
            eTags: etags,
            commits: merkleTreeHeadToJSON({ root: merkleRootOfLeafHashes('sha256', [finalCpLeaf]), size: 1 }),
            createdAt: '2026-08-01T12:15:00.000Z',
            final: true,
            next: {
                epoch: 2,
                profiles: EpochProfiles.parse({
                    canonicalization: 'styx-canonical-json-v1',
                    identificationHash: 'sha512',
                    commit: COMMIT_CONTEXT,
                    checkpoint: CHECKPOINT_CONTEXT,
                    priceStatement: PRICE_STATEMENT_CONTEXT,
                }).toJSON(),
            },
        };
        const finalCpId = shaHex('sha256', canonicalJSONBytes(finalCpContent));
        history.takeCheckpoint({ '@id': finalCpId, ...finalCpContent });

        const epoch2 = history.startNextEpoch();
        expect(epoch2.keyStatements()).toHaveLength(2);

        // Build & verify general proofs of absence (between-adjacent, before-first, after-last, empty-array, absent-ancestor)!
        const effTag = net.effectiveTreeETag('sha256');
        const attContent: JSONObject = {
            '@context': 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/attestation/v1',
            roamingNetworkId: 'rn1',
            commitId: genesisId,
            revision: 0,
            eTag: etagToJSON(effTag, 'hex'),
            role: SignatureRoles.RoamingNetworkOperator,
            signer: 'rn1-RNO',
            signedAt: T0,
            validUntil: '2026-08-01T13:00:00.000Z',
            algorithm: 'Ed25519',
            keyId: alphaSig.id,
        };
        const attJson: JSONObject = {
            ...attContent,
            value: signEd25519(ALPHA_SIG.seed, canonicalJSONBytes(attContent)),
        };

        const anchor2 = TrustAnchor.fromJSON({
            '@id': 'rn1',
            urls: ['https://poi.example.org/RNs/rn1'],
            keys: [alphaId2.id],
            minConsensus: 1,
        });

        const pathS1 = [
            { childArray: 'chargingStationOperators', id: 'DE*GEF' },
            { childArray: 'chargingPools', id: 'DE*GEF*P1' },
            { childArray: 'chargingStations', id: 'DE*GEF*S1' },
        ];
        const absProof = buildAbsenceProof(
            net,
            { id: genesisId, revision: 0 },
            {
                path: pathS1,
                childArray: 'EVSEs',
                targetIds: ['DE*GEF*E1*0', 'DE*GEF*E1*2', 'DE*GEF*E1*9'],
            },
        );
        const absProofSigned: JSONObject = { ...absProof.json, attestations: [attJson] };

        const verifiedAbs = verifyAbsenceProof(
            anchor2,
            absProofSigned,
            {
                path: pathS1,
                childArray: 'EVSEs',
                targetIds: ['DE*GEF*E1*0', 'DE*GEF*E1*2', 'DE*GEF*E1*9'],
            },
            { at: '2026-08-01T12:05:00.000Z' },
        );
        expect(verifiedAbs.resolutions.map(r => r.proofForm)).toEqual(['before-first', 'between-adjacent', 'after-last']);
        const authority = TrustContext.create(anchor2, KeyStatement.parse(ks2Json), {
            trustedIdentityKeyIds: anchor2.keys,
            at: '2026-08-01T12:05:00.000Z',
        });
        const query = { path: pathS1, childArray: 'EVSEs', targetIds: ['DE*GEF*E1*0', 'DE*GEF*E1*2', 'DE*GEF*E1*9'] };
        expect(verifyAbsenceProof(authority, absProofSigned, query).resolutions).toEqual(verifiedAbs.resolutions);

        const verifiedByETag = verifyAbsenceProofAgainstETag('rn1', effTag, absProof, {
            path: pathS1,
            childArray: 'EVSEs',
            targetIds: ['DE*GEF*E1*0', 'DE*GEF*E1*2', 'DE*GEF*E1*9'],
        });
        expect(verifiedByETag.trustSource).toBe('checkpoint-etag');
        const targets = Array.from({ length: 16 }, (_, i) => 'DE*GEF*E1*9' + String(i));
        const verifyTargets = (targetIds: string[]): ReturnType<typeof verifyAbsenceProofAgainstETag> =>
            verifyAbsenceProofAgainstETag('rn1', effTag, absProof, { ...query, targetIds });
        expect(verifyTargets(targets).resolutions).toHaveLength(16);
        for (const invalid of [[], [''], [' target '], ['duplicate', 'duplicate'], [...targets, 'DE*GEF*E1*99']])
            expect(() => verifyTargets(invalid)).toThrow();
        expect(() => verifyAbsenceProofAgainstETag('rn2', effTag, absProof, query)).toThrow(/does not match/);
        expect(() => verifyAbsenceProofAgainstETag('rn1', { ...effTag, format: 'json' }, absProof, query)).toThrow(
            /effectiveTree/,
        );
        expect(() => verifyAbsenceProofAgainstETag('rn1', effTag, absProof, { ...query, childArray: 'unknown' })).toThrow(
            /Unknown/,
        );
        for (const step of [
            { childArray: '', id: 'x' },
            { childArray: 'x', id: '' },
            { childArray: 'unknown', id: 'x' },
        ])
            expect(() => verifyAbsenceProofAgainstETag('rn1', effTag, absProof, { ...query, path: [step] })).toThrow(
                /path|Unknown/,
            );
        expect(() => buildAbsenceProof(net, { id: genesisId, revision: 0 }, { ...query, childArray: 'unknown' })).toThrow(
            /Unknown/,
        );
        expect(() => buildAbsenceProof(net, { id: genesisId, revision: 0 }, { ...query, targetIds: ['DE*GEF*E1*1'] })).toThrow(
            /present/,
        );

        // Empty array (gridOperators omitted on root)
        const emptyProof = buildAbsenceProof(
            net,
            { id: genesisId, revision: 0 },
            {
                childArray: 'gridOperators',
                targetIds: ['DE*GRID'],
            },
        );
        const verifiedEmpty = verifyAbsenceProofAgainstETag('rn1', effTag, emptyProof, {
            childArray: 'gridOperators',
            targetIds: ['DE*GRID'],
        });
        expect(verifiedEmpty.resolutions[0]?.proofForm).toBe('empty-array');

        // Absent ancestor (missing station DE*GEF*S15 between S1 and S2)
        const ancProof = buildAbsenceProof(
            net,
            { id: genesisId, revision: 0 },
            {
                path: [
                    { childArray: 'chargingStationOperators', id: 'DE*GEF' },
                    { childArray: 'chargingPools', id: 'DE*GEF*P1' },
                    { childArray: 'chargingStations', id: 'DE*GEF*S15' },
                ],
                childArray: 'EVSEs',
                targetIds: ['DE*GEF*E15*1'],
            },
        );
        const verifiedAnc = verifyAbsenceProofAgainstETag('rn1', effTag, ancProof, {
            path: [
                { childArray: 'chargingStationOperators', id: 'DE*GEF' },
                { childArray: 'chargingPools', id: 'DE*GEF*P1' },
                { childArray: 'chargingStations', id: 'DE*GEF*S15' },
            ],
            childArray: 'EVSEs',
            targetIds: ['DE*GEF*E15*1'],
        });
        expect(verifiedAnc.absentAncestor?.absentId).toBe('DE*GEF*S15');
        expect(verifiedAnc.absentAncestor?.proofForm).toBe('between-adjacent');

        // POIClient.absenceProof over custom fetch
        const client = new POIClient(anchor2, {
            fetch: async (): Promise<{ ok: boolean; status: number; text(): Promise<string> }> => {
                await Promise.resolve();
                return {
                    ok: true,
                    status: 200,
                    text: async (): Promise<string> => {
                        await Promise.resolve();
                        return JSON.stringify(absProofSigned);
                    },
                };
            },
        });
        const checkedAbs = await client.absenceProof(
            {
                path: pathS1,
                childArray: 'EVSEs',
                targetIds: ['DE*GEF*E1*0', 'DE*GEF*E1*2', 'DE*GEF*E1*9'],
            },
            { at: '2026-08-01T12:05:00.000Z' },
        );
        expect(checkedAbs.absence.resolutions).toHaveLength(3);
    });

    it('verifies GDPR archive redaction, sha512 checkpoint evidence renewal chains and witness-anchored epoch recovery', () => {
        const alphaId = POIPublicKey.parse({ '@id': ALPHA_ID1.id, key: ALPHA_ID1.cose, holder: 'Alpha', notAfter: KEY_EXP });
        const betaId = POIPublicKey.parse({ '@id': BETA_ID1.id, key: BETA_ID1.cose, holder: 'Beta', notAfter: KEY_EXP });
        const alphaSg = POIPublicKey.parse({
            '@id': ALPHA_SIG.id,
            key: ALPHA_SIG.cose,
            holder: 'Alpha',
            usages: [KeyUsages.Party],
            notAfter: KEY_EXP,
        });
        const betaSg = POIPublicKey.parse({
            '@id': BETA_SIG.id,
            key: BETA_SIG.cose,
            holder: 'Beta',
            usages: [KeyUsages.Party],
            notAfter: '2026-08-01T12:13:00.000Z',
        });
        const gefSig = POIPublicKey.parse({
            '@id': GEF_SIG.id,
            key: GEF_SIG.cose,
            usages: [KeyUsages.PriceStatements, KeyUsages.StatusStatements],
            notAfter: KEY_EXP,
        });
        const wit1Key = POIPublicKey.parse({ '@id': WIT_1.id, key: WIT_1.cose, notAfter: KEY_EXP });
        const wit2Key = POIPublicKey.parse({ '@id': WIT_2.id, key: WIT_2.cose, notAfter: KEY_EXP });

        const orderedIds = [alphaId, betaId].sort((a, b) => (a.id < b.id ? -1 : 1));
        const ksJson = signKeyStatement({
            rnId: 'rn1',
            rnoId: 'rn1-RNO',
            keys: orderedIds,
            minCons: 2,
            signedAt: T0,
            validUntil: T0_EXP,
            signers: [ALPHA_ID1, BETA_ID1],
        });
        const certA = signSigningCert({
            rnoId: 'rn1-RNO',
            signingKey: alphaSg,
            signedAt: T0,
            signerId: ALPHA_ID1.id,
            signerSeed: ALPHA_ID1.seed,
        });
        const certB = signSigningCert({
            rnoId: 'rn1-RNO',
            signingKey: betaSg,
            signedAt: T0,
            signerId: BETA_ID1.id,
            signerSeed: BETA_ID1.seed,
        });
        const orderedCerts = [certA, certB].sort((a, b) => {
            const ka =
                typeof (a['signingKey'] as JSONObject)['@id'] === 'string'
                    ? ((a['signingKey'] as JSONObject)['@id'] as string)
                    : '';
            const kb =
                typeof (b['signingKey'] as JSONObject)['@id'] === 'string'
                    ? ((b['signingKey'] as JSONObject)['@id'] as string)
                    : '';
            return ka < kb ? -1 : 1;
        });

        const operatorJson: JSONObject = {
            '@id': 'rn1-RNO',
            name: { en: 'Operator' },
            created: '2026-01-01T00:00:00.000Z',
            lastChange: T0,
            minConsensus: 2,
            identityKeys: orderedIds.map(k => without(k.json, '@context')),
            keyStatement: ksJson,
            signingKeyCertificates: orderedCerts,
        };

        const net0 = buildSampleNetwork(operatorJson, gefSig);
        const etags0 = net0.eTags().map((e: ETag) => etagToJSON(e, 'hex'));
        const genUnsigned: JSONObject = {
            '@context': COMMIT_CONTEXT,
            roamingNetworkId: 'rn1',
            revision: 0,
            eTags: etags0,
        };
        const genId = shaHex('sha256', canonicalJSONBytes(genUnsigned));
        const genJson = { '@id': genId, ...genUnsigned };

        // Commit 1 removes station DE*GEF*S2
        const net1Raw = clone(net0.content);
        const csoArr = net1Raw['chargingStationOperators'] as JSONObject[];
        const firstCso = csoArr[0];
        if (firstCso === undefined) throw new Error('Missing CSO');
        const poolArr = firstCso['chargingPools'] as JSONObject[];
        const firstPool = poolArr[0];
        if (firstPool === undefined) throw new Error('Missing pool');
        const stations = firstPool['chargingStations'] as JSONObject[];
        const removedStation = stations.find(s => s['@id'] === 'DE*GEF*S2');
        if (removedStation === undefined) throw new Error('Missing station S2');
        firstPool['chargingStations'] = stations.filter(s => s !== removedStation);
        const net1 = RoamingNetwork.parse(net1Raw);
        const etags1 = net1.eTags().map((e: ETag) => etagToJSON(e, 'hex'));

        const cs1: JSONObject = {
            roamingNetworkId: 'rn1',
            createdAt: '2026-08-01T12:02:00.000Z',
            beforeETags: etags0,
            afterETags: etags1,
            changes: [{ kind: 'Remove', entityType: 'ChargingStation', entityId: 'DE*GEF*S2' }],
        };
        const changeId = changeSetIdentification(cs1);
        cs1['@id'] = changeId;
        const c1Unsigned: JSONObject = {
            '@context': COMMIT_CONTEXT,
            roamingNetworkId: 'rn1',
            revision: 1,
            eTags: etags1,
            parentIds: [genId],
            changeSet: cs1,
        };
        const c1Id = shaHex('sha256', canonicalJSONBytes(c1Unsigned));
        const c1Json = { '@id': c1Id, ...c1Unsigned };

        // PriceStatement + StatusStatement in Checkpoint 0!
        const psUnsigned: JSONObject = {
            '@context': PRICE_STATEMENT_CONTEXT,
            roamingNetworkId: 'rn1',
            entityType: 'EVSE',
            entityId: 'DE*GEF*E1*1',
            priceStatus: {
                prices: [
                    {
                        chargingTariffId: 'DE*GEF*T1',
                        elements: [{ priceComponents: [{ type: 'ENERGY', price: Decimal.parse('0.42'), stepSize: 1 }] }],
                    },
                ],
            },
            validFrom: '2026-08-01T12:01:00.000Z',
            sequence: 0,
            role: 'chargingStationOperator',
            signer: 'DE*GEF',
            signedAt: '2026-08-01T12:01:00.000Z',
            algorithm: 'Ed25519',
            keyId: gefSig.id,
        };
        const psJson: JSONObject = { ...psUnsigned, value: signEd25519(GEF_SIG.seed, canonicalJSONBytes(psUnsigned)) };
        const parsedPs = PriceStatement.parse(psJson);

        const ssUnsigned: JSONObject = {
            '@context': STATUS_STATEMENT_CONTEXT,
            roamingNetworkId: 'rn1',
            entityType: 'EVSE',
            entityId: 'DE*GEF*E1*1',
            status: 'charging',
            validFrom: '2026-08-01T12:01:00.000Z',
            sequence: 0,
            role: 'chargingStationOperator',
            signer: 'DE*GEF',
            signedAt: '2026-08-01T12:01:00.000Z',
            algorithm: 'Ed25519',
            keyId: gefSig.id,
        };
        const ssJson: JSONObject = { ...ssUnsigned, value: signEd25519(GEF_SIG.seed, canonicalJSONBytes(ssUnsigned)) };
        const parsedSs = StatusStatement.parse(ssJson);

        const cp0Commits = [
            leafHash('sha256', canonicalJSONBytes({ commitId: genId, eTags: etags0, revision: 0 })),
            leafHash('sha256', canonicalJSONBytes({ commitId: c1Id, eTags: etags1, revision: 1 })),
        ];
        const cp0Unsigned: JSONObject = {
            '@context': CHECKPOINT_CONTEXT,
            roamingNetworkId: 'rn1',
            epoch: 1,
            sequence: 0,
            commitId: c1Id,
            revision: 1,
            eTags: etags1,
            commits: merkleTreeHeadToJSON({ root: merkleRootOfLeafHashes('sha256', cp0Commits), size: 2 }),
            priceStatements: merkleTreeHeadToJSON(priceStatementsRoot([parsedPs], 'sha256')),
            statusStatements: merkleTreeHeadToJSON(statusStatementsRoot([parsedSs], 'sha256')),
            createdAt: '2026-08-01T12:05:00.000Z',
        };

        const signedCheckpoint = (unsigned: JSONObject, betaAt = '2026-08-01T12:05:00.000Z'): JSONObject => {
            const id = shaHex('sha256', canonicalJSONBytes(unsigned));
            const signCp = (role: string, signer: string, keyId: string, seed: string): JSONObject => {
                const sigInput: JSONObject = {
                    '@context': CHECKPOINT_SIGNATURE_CONTEXT,
                    algorithm: 'Ed25519',
                    keyId,
                    role,
                    signedAt: keyId === betaSg.id ? betaAt : '2026-08-01T12:05:00.000Z',
                    signer,
                    checkpoint: { '@id': id, ...unsigned },
                };
                return {
                    role,
                    signer,
                    signedAt: keyId === betaSg.id ? betaAt : '2026-08-01T12:05:00.000Z',
                    algorithm: 'Ed25519',
                    keyId,
                    value: signEd25519(seed, canonicalJSONBytes(sigInput)),
                };
            };
            return {
                '@id': id,
                ...unsigned,
                signatures: [
                    signCp(SignatureRoles.RoamingNetworkOperator, 'rn1-RNO', alphaSg.id, ALPHA_SIG.seed),
                    signCp(SignatureRoles.RoamingNetworkOperator, 'rn1-RNO', betaSg.id, BETA_SIG.seed),
                    signCp(SignatureRoles.Witness, 'WITNESS-1', wit1Key.id, WIT_1.seed),
                    signCp(SignatureRoles.Witness, 'WITNESS-2', wit2Key.id, WIT_2.seed),
                ],
            };
        };
        const cp0Json = signedCheckpoint(cp0Unsigned);
        const cp0Id = cp0Json['@id'] as string;

        // 1. Archive Segment with archived price/status statements + GDPR redaction of DE*GEF*S2!
        const segmentJson: JSONObject = {
            '@context': ARCHIVE_SEGMENT_CONTEXT,
            info: {
                '@context': ARCHIVE_SEGMENT_INFO_CONTEXT,
                number: 1,
                rootId: genId,
                endId: c1Id,
                fromRevision: 0,
                toRevision: 1,
                size: 1,
                archivedAt: '2026-08-01T12:06:00.000Z',
                commitIds: [c1Id],
            },
            base: {
                commit: genJson,
                roamingNetwork: net0.content,
            },
            commits: [c1Json],
            checkpointPriceStatements: [{ checkpointId: cp0Id, priceStatements: [psJson] }],
            checkpointStatusStatements: [{ checkpointId: cp0Id, statusStatements: [ssJson] }],
        };

        const redactedSeg = redactArchiveSegment(
            segmentJson,
            [{ entityType: 'ChargingStation', entityId: 'DE*GEF*S2' }],
            '2026-08-01T12:08:00.000Z',
            'GDPR Art. 17 erasure',
        );
        expect(canonicalJSON(redactedSeg['base'] ?? null).includes('DE*GEF*S2')).toBe(false);
        expect(canonicalJSON(redactedSeg).includes('DE*GEF*E2*1')).toBe(false);
        expect(canonicalJSON(redactedSeg).includes(changeId)).toBe(false);

        for (const malformed of [
            { ...segmentJson, '@context': 'foreign' },
            { ...segmentJson, commits: [] },
            { ...segmentJson, commits: [null] },
        ]) {
            const outcome = check(() => new VerificationBudget().run(() => verifyArchiveSegment(malformed)));
            expect(outcome).toMatchObject({ ok: false, reasonCode: 'ARCHIVE_INVALID' });
            expect(outcome).not.toHaveProperty('incomplete');
        }
        const limited = new VerificationBudget({ limits: { maxArchiveCommits: 0 } });
        expect(check(() => limited.run(() => verifyArchiveSegment(redactedSeg, [cp0Json])))).toMatchObject({
            ok: false,
            reasonCode: 'RESOURCE_LIMIT_EXCEEDED',
            incomplete: true,
        });
        const verifiedSeg = verifyArchiveSegment(redactedSeg, [cp0Json]);
        expect(verifiedSeg.baseRedacted).toBe(true);
        expect(verifiedSeg.redactedCommitIds).toEqual([c1Id]);
        expect(verifiedSeg.archivedPriceCheckpointCount).toBe(1);
        expect(verifiedSeg.archivedStatusCheckpointCount).toBe(1);

        // Refuses redacted commit when checkpoint coverage is missing
        expect(() => verifyArchiveSegment(redactedSeg, [])).toThrow(/checkpoint/i);

        // 2. Post-Quantum / SHA-512 CheckpointEvidenceRecord + renewal chain!
        const oldAnchor = TrustAnchor.fromJSON({
            '@id': 'rn1',
            urls: ['https://poi.example.org/RNs/rn1'],
            keys: orderedIds.map(k => [k.id]),
            minConsensus: 2,
        });
        const ksObj = KeyStatement.parse({ '@context': KEY_STATEMENT_CONTEXT, ...ksJson });
        const trustCtx = TrustContext.create(oldAnchor, ksObj, {
            trustedIdentityKeyIds: oldAnchor.keys,
            at: Date.parse('2026-08-01T12:15:00.000Z'),
        });

        const emptyBatches: JSONObject[] = [
            { checkpointPriceStatements: [{ checkpointId: cp0Id, priceStatements: [] }] },
            { checkpointStatusStatements: [{ checkpointId: cp0Id, statusStatements: [] }] },
        ];
        for (const empty of emptyBatches) {
            const result = check(() => verifyArchiveSegment({ ...segmentJson, ...empty }));
            expect(result).toMatchObject({ ok: false, reasonCode: 'ARCHIVE_INVALID' });
            if (!result.ok) expect(result.error).toContain('non-empty');
        }

        // Counts inherited from WWCP_POI3 include parsed batches even when no root was supplied.
        const incompleteTrace = new VerificationTrace();
        const unchecked = verifyArchiveSegment(segmentJson, [], incompleteTrace);
        expect(incompleteTrace.steps[0]?.children?.filter(step => step.id === 'archive.batch')).toEqual([
            expect.objectContaining({ result: 'missing', disposition: 'price', reasonCode: 'CHECKPOINT_MISSING' }),
            expect.objectContaining({ result: 'missing', disposition: 'status', reasonCode: 'CHECKPOINT_MISSING' }),
        ]);

        expect(unchecked.uncoveredCommitIds).toEqual([genId, c1Id]);
        expect(unchecked.archivedPriceCheckpointCount).toBe(1);
        expect(unchecked.priceCoverage).toEqual({
            supplied: 1,
            parsed: 1,
            integrityVerified: 0,
            authorityVerified: 0,
            missingCheckpointIds: [cp0Id],
        });
        expect(unchecked.statusCoverage).toEqual(unchecked.priceCoverage);
        expect(verifiedSeg.uncoveredCommitIds).toEqual([]);
        expect(verifiedSeg.priceCoverage).toEqual({
            supplied: 1,
            parsed: 1,
            integrityVerified: 1,
            authorityVerified: 0,
            missingCheckpointIds: [],
        });
        expect(verifiedSeg.statusCoverage).toEqual(verifiedSeg.priceCoverage);

        const archiveEvidence = [{ checkpoint: cp0Json, operator: operatorJson }];
        const archivePolicy = {
            requiredWitnesses: 2,
            witnesses: [
                { witness: 'WITNESS-1', key: wit1Key },
                { witness: 'WITNESS-2', key: wit2Key },
            ],
        };
        for (const segment of [segmentJson, redactedSeg]) {
            const trace = new VerificationTrace();
            const trusted = verifyTrustedArchiveSegment(trustCtx, segment, archiveEvidence, archivePolicy, trace);
            expect(trace.steps[0]?.children).toEqual(
                expect.arrayContaining([
                    expect.objectContaining({ id: 'checkpoint.verify', checkpointId: cp0Id, result: 'valid' }),
                    expect.objectContaining({ id: 'archive.commits', counted: 2, required: 2 }),
                    expect.objectContaining({ id: 'archive.batch', disposition: 'price', checkpointId: cp0Id }),
                    expect.objectContaining({ id: 'archive.batch', disposition: 'status', checkpointId: cp0Id }),
                ]),
            );
            expect(trusted.priceCoverage).toEqual({ ...verifiedSeg.priceCoverage, authorityVerified: 1 });
            expect(trusted.statusCoverage).toEqual(trusted.priceCoverage);
            expect(trusted.authorities[0]?.checkpointId).toBe(cp0Id);
            expect(trusted.authorities[0]?.signedBy).toHaveLength(2);
            expect(trusted.authorities[0]?.witnessedBy).toEqual(['WITNESS-1', 'WITNESS-2']);
        }
        expect(() => verifyTrustedArchiveSegment(trustCtx, segmentJson, [])).toThrow(/authenticated checkpoints/);
        expect(() => verifyTrustedArchiveSegment(trustCtx, segmentJson, archiveEvidence, { requiredWitnesses: 1 })).toThrow(
            /quorum/,
        );
        expect(() =>
            verifyTrustedArchiveSegment(trustCtx, segmentJson, archiveEvidence, {
                revocations: [{ keyId: alphaSg.id, invalidFrom: 0 }],
            }),
        ).toThrow(/quorum/);
        expect(() => verifyTrustedArchiveSegment(trustCtx, segmentJson, [...archiveEvidence, ...archiveEvidence])).toThrow(
            /does not follow/,
        );
        const missing = { ...segmentJson, checkpointStatusStatements: [{ checkpointId: genId, statusStatements: [ssJson] }] };
        expect(verifyArchiveSegment(missing, [cp0Json]).statusCoverage.missingCheckpointIds).toEqual([genId]);
        expect(() => verifyTrustedArchiveSegment(trustCtx, missing, archiveEvidence)).toThrow(/batch lacks/);

        // Two separate signed boundaries for the same archive, supplied out of order.
        const firstHead = signedCheckpoint({
            ...cp0Unsigned,
            commitId: genId,
            revision: 0,
            eTags: etags0,
            commits: merkleTreeHeadToJSON({ root: merkleRootOfLeafHashes('sha256', cp0Commits.slice(0, 1)), size: 1 }),
        });
        const lastHead = signedCheckpoint({
            ...cp0Unsigned,
            sequence: 1,
            previousId: firstHead['@id'] as string,
            commits: merkleTreeHeadToJSON({ root: merkleRootOfLeafHashes('sha256', cp0Commits.slice(1)), size: 1 }),
        });
        const split = without(segmentJson, 'checkpointPriceStatements', 'checkpointStatusStatements');
        const line = [lastHead, firstHead].map(checkpoint => ({ checkpoint, operator: operatorJson }));
        expect(verifyTrustedArchiveSegment(trustCtx, split, line, archivePolicy).verifiedCheckpointIds).toEqual([
            firstHead['@id'],
            lastHead['@id'],
        ]);
        for (const boundary of line)
            expect(() => verifyTrustedArchiveSegment(trustCtx, split, [boundary])).toThrow(/cover every archive commit/);

        // A later segment starts at the signed head of cp0. Its first tree alone cannot cover the base.
        const cs2: JSONObject = {
            roamingNetworkId: 'rn1',
            createdAt: '2026-08-01T12:04:00.000Z',
            beforeETags: etags1,
            afterETags: etags0,
            changes: [
                {
                    kind: 'Add',
                    entityType: 'ChargingStation',
                    entityId: 'DE*GEF*S2',
                    newValue: removedStation,
                    parentEntityType: 'ChargingPool',
                    parentEntityId: firstPool['@id'] as string,
                },
            ],
        };
        cs2['@id'] = changeSetIdentification(cs2);
        const c2 = { ...c1Unsigned, revision: 2, parentIds: [c1Id], eTags: etags0, changeSet: cs2 };
        const c2Id = shaHex('sha256', canonicalJSONBytes(c2));
        const nextSegment = {
            info: {
                ...(segmentJson['info'] as JSONObject),
                number: 2,
                rootId: c1Id,
                endId: c2Id,
                fromRevision: 1,
                toRevision: 2,
                commitIds: [c2Id],
            },
            base: { commit: c1Json, roamingNetwork: net1.content },
            commits: [{ '@id': c2Id, ...c2 }],
        };
        const nextHead = signedCheckpoint({
            ...without(cp0Unsigned, 'priceStatements', 'statusStatements'),
            sequence: 1,
            previousId: cp0Id,
            commitId: c2Id,
            revision: 2,
            eTags: etags0,
            commits: merkleTreeHeadToJSON({
                root: leafHash('sha256', canonicalJSONBytes({ commitId: c2Id, eTags: etags0, revision: 2 })),
                size: 1,
            }),
        });
        const nextEvidence = [{ checkpoint: nextHead, operator: operatorJson }];
        expect(() => verifyTrustedArchiveSegment(trustCtx, nextSegment, nextEvidence)).toThrow(/cover every archive commit/);
        const nextReport = verifyTrustedArchiveSegment(trustCtx, nextSegment, [...archiveEvidence, ...nextEvidence]);
        expect(nextReport.uncoveredCommitIds).toEqual([]);
        expect(nextReport.authorities).toHaveLength(2);
        expect(nextReport.verifiedCheckpointIds).toEqual([nextHead['@id']]);

        const er0Unsigned = buildCheckpointEvidenceContent({
            roamingNetworkId: 'rn1',
            sourceEpoch: 1,
            targetEpoch: 2,
            sequence: 0,
            hashAlgorithm: 'sha512',
            signatureAlgorithms: ['Ed25519', 'ML-DSA-65'],
            checkpoints: [cp0Json],
            createdAt: '2026-08-01T12:10:00.000Z',
        });
        const signEr = (
            unsigned: JSONObject,
            role: string,
            signer: string,
            keyId: string,
            seed: string,
            atIso: string,
        ): JSONObject => ({
            role,
            signer,
            signedAt: atIso,
            algorithm: 'Ed25519',
            keyId,
            value: signEd25519(seed, checkpointEvidenceSigningBytes(unsigned, role, signer, 'Ed25519', keyId, atIso)),
        });
        const signErML = (unsigned: JSONObject, role: string, signer: string, key: MLDSAKey, atIso: string): JSONObject => ({
            role,
            signer,
            signedAt: atIso,
            algorithm: 'ML-DSA-65',
            keyId: key.key.id,
            value: key.sign(checkpointEvidenceSigningBytes(unsigned, role, signer, 'ML-DSA-65', key.key.id, atIso)),
        });
        const er0Json: JSONObject = {
            ...er0Unsigned,
            signatures: [
                signEr(
                    er0Unsigned,
                    SignatureRoles.RoamingNetworkOperator,
                    'rn1-RNO',
                    alphaSg.id,
                    ALPHA_SIG.seed,
                    '2026-08-01T12:10:00.000Z',
                ),
                signEr(
                    er0Unsigned,
                    SignatureRoles.RoamingNetworkOperator,
                    'rn1-RNO',
                    betaSg.id,
                    BETA_SIG.seed,
                    '2026-08-01T12:10:00.000Z',
                ),
                signEr(er0Unsigned, SignatureRoles.Witness, 'WITNESS-1', wit1Key.id, WIT_1.seed, '2026-08-01T12:10:00.000Z'),
            ],
        };

        const verEr0 = verifyCheckpointEvidenceRecord(trustCtx, er0Json, [cp0Json], {
            operator: operatorJson,
            policy: {
                ...CLASSICAL,
                requireOperatorQuorum: true,
                witnesses: [{ witness: 'WITNESS-1', key: wit1Key }],
                requiredWitnesses: 1,
            },
        });
        expect(verEr0.signedByHolders).toHaveLength(2);
        expect(verEr0.witnessedBy).toEqual(['WITNESS-1']);

        // Renewal sequence 1
        const er1Unsigned = buildCheckpointEvidenceContent({
            roamingNetworkId: 'rn1',
            sourceEpoch: 1,
            targetEpoch: 3,
            sequence: 1,
            previousRecordDigest: verEr0.recordDigest,
            hashAlgorithm: 'sha512',
            signatureAlgorithms: ['Ed25519', 'ML-DSA-65'],
            checkpoints: [cp0Json],
            createdAt: '2026-08-01T12:12:00.000Z',
        });
        const er1Json: JSONObject = {
            ...er1Unsigned,
            signatures: [
                signEr(
                    er1Unsigned,
                    SignatureRoles.RoamingNetworkOperator,
                    'rn1-RNO',
                    alphaSg.id,
                    ALPHA_SIG.seed,
                    '2026-08-01T12:12:00.000Z',
                ),
                signEr(
                    er1Unsigned,
                    SignatureRoles.RoamingNetworkOperator,
                    'rn1-RNO',
                    betaSg.id,
                    BETA_SIG.seed,
                    '2026-08-01T12:12:00.000Z',
                ),
                signEr(er1Unsigned, SignatureRoles.Witness, 'WITNESS-1', wit1Key.id, WIT_1.seed, '2026-08-01T12:12:00.000Z'),
            ],
        };
        const verEr1 = verifyCheckpointEvidenceRecord(trustCtx, er1Json, [cp0Json], {
            operator: operatorJson,
            previousRecord: er0Json,
            policy: {
                ...CLASSICAL,
                requireOperatorQuorum: true,
                witnesses: [{ witness: 'WITNESS-1', key: wit1Key }],
                requiredWitnesses: 1,
            },
        });
        expect(verEr1.record.sequence).toBe(1);

        // Refuses sha256 on evidence record
        expect(() =>
            verifyCheckpointEvidenceRecord(
                trustCtx,
                {
                    ...er0Json,
                    '@context': CHECKPOINT_EVIDENCE_RECORD_CONTEXT,
                    hashAlgorithm: 'sha256',
                },
                [cp0Json],
            ),
        ).toThrow(/sha384 or sha512/i);

        // As WWCP_POI3 verifies an evidence record (14.13): a signature that does not count is passed over.
        const erWith = (signatures: JSONObject[]): JSONObject => ({ ...er0Unsigned, signatures });
        const alphaEr = signEr(
            er0Unsigned,
            SignatureRoles.RoamingNetworkOperator,
            'rn1-RNO',
            alphaSg.id,
            ALPHA_SIG.seed,
            '2026-08-01T12:10:00.000Z',
        );
        const betaEr = signEr(
            er0Unsigned,
            SignatureRoles.RoamingNetworkOperator,
            'rn1-RNO',
            betaSg.id,
            BETA_SIG.seed,
            '2026-08-01T12:10:00.000Z',
        );
        const wit1Er = signEr(
            er0Unsigned,
            SignatureRoles.Witness,
            'WITNESS-1',
            wit1Key.id,
            WIT_1.seed,
            '2026-08-01T12:10:00.000Z',
        );
        const forged = (sig: JSONObject): JSONObject => ({
            ...sig,
            value: signEd25519(WIT_2.seed, new TextEncoder().encode('another input')),
        });
        const bothWitnesses = {
            witnesses: [
                { witness: 'WITNESS-1', key: wit1Key },
                { witness: 'WITNESS-2', key: wit2Key },
            ],
        };

        // An invalid signature of a known witness key does not spoil the record another witness signed.
        const wit2Forged = forged(
            signEr(er0Unsigned, SignatureRoles.Witness, 'WITNESS-2', wit2Key.id, WIT_2.seed, '2026-08-01T12:10:00.000Z'),
        );
        expect(
            verifyCheckpointEvidenceRecord(trustCtx, erWith([alphaEr, betaEr, wit1Er, wit2Forged]), [cp0Json], {
                operator: operatorJson,
                policy: { ...CLASSICAL, ...bothWitnesses, requiredWitnesses: 1 },
            }).witnessedBy,
        ).toEqual(['WITNESS-1']);

        // An invalid signature of a known operator key counts for no holder: the quorum is missed, nothing thrown before.
        expect(() =>
            verifyCheckpointEvidenceRecord(trustCtx, erWith([alphaEr, forged(betaEr), wit1Er]), [cp0Json], {
                operator: operatorJson,
                policy: CLASSICAL,
            }),
        ).toThrow('Checkpoint evidence record carries 1 RNO holder signature(s), requiring 2!');

        // A signature made before the record was created counts for nothing.
        const wit1Early = signEr(
            er0Unsigned,
            SignatureRoles.Witness,
            'WITNESS-1',
            wit1Key.id,
            WIT_1.seed,
            '2026-08-01T12:09:59.999Z',
        );
        expect(() =>
            verifyCheckpointEvidenceRecord(trustCtx, erWith([alphaEr, betaEr, wit1Early]), [cp0Json], {
                operator: operatorJson,
                policy: { ...CLASSICAL, ...bothWitnesses, requiredWitnesses: 1 },
            }),
        ).toThrow('Checkpoint evidence record is witnessed by 0 trusted witness(es), requiring 1!');

        // Revoked keys: a witness key, and the identity key that certified the signing key of Alpha.
        expect(() =>
            verifyCheckpointEvidenceRecord(trustCtx, er0Json, [cp0Json], {
                operator: operatorJson,
                policy: {
                    ...CLASSICAL,
                    ...bothWitnesses,
                    requiredWitnesses: 1,
                    revocations: [{ keyId: wit1Key.id, invalidFrom: '2026-08-01T12:10:00.000Z' }],
                },
            }),
        ).toThrow('Checkpoint evidence record is witnessed by 0 trusted witness(es), requiring 1!');
        expect(() =>
            verifyCheckpointEvidenceRecord(trustCtx, er0Json, [cp0Json], {
                operator: operatorJson,
                policy: { ...CLASSICAL, revocations: [{ keyId: alphaId.id, invalidFrom: '2026-08-01T12:00:00.000Z' }] },
            }),
        ).toThrow('Checkpoint evidence record carries 1 RNO holder signature(s), requiring 2!');
        // Revoked only after it signed: it still counts.
        expect(
            verifyCheckpointEvidenceRecord(trustCtx, er0Json, [cp0Json], {
                operator: operatorJson,
                policy: { ...CLASSICAL, revocations: [{ keyId: alphaId.id, invalidFrom: '2026-08-01T12:10:00.001Z' }] },
            }).signedByHolders,
        ).toHaveLength(2);

        // Without the quorum of the operator required, its holders still count: Alpha alone suffices for a record.
        expect(
            verifyCheckpointEvidenceRecord(trustCtx, erWith([alphaEr]), [cp0Json], {
                operator: operatorJson,
                policy: { ...CLASSICAL, requireOperatorQuorum: false },
            }).signedByHolders,
        ).toEqual(['Alpha']);

        // Without the operator, no holder is found: the quorum is missed.
        expect(() => verifyCheckpointEvidenceRecord(trustCtx, er0Json, [cp0Json], { policy: CLASSICAL })).toThrow(
            'Checkpoint evidence record carries 0 RNO holder signature(s), requiring 2!',
        );

        // A renewal moving from sha384 to sha512 names the record before by its sha512 digest.
        const er384Unsigned = buildCheckpointEvidenceContent({
            roamingNetworkId: 'rn1',
            sourceEpoch: 1,
            targetEpoch: 2,
            sequence: 0,
            hashAlgorithm: 'sha384',
            signatureAlgorithms: ['Ed25519', 'ML-DSA-65'],
            checkpoints: [cp0Json],
            createdAt: '2026-08-01T12:10:00.000Z',
        });
        const er384Json: JSONObject = {
            ...er384Unsigned,
            signatures: [
                signEr(
                    er384Unsigned,
                    SignatureRoles.RoamingNetworkOperator,
                    'rn1-RNO',
                    alphaSg.id,
                    ALPHA_SIG.seed,
                    '2026-08-01T12:10:00.000Z',
                ),
                signEr(
                    er384Unsigned,
                    SignatureRoles.RoamingNetworkOperator,
                    'rn1-RNO',
                    betaSg.id,
                    BETA_SIG.seed,
                    '2026-08-01T12:10:00.000Z',
                ),
            ],
        };
        const er512Unsigned = buildCheckpointEvidenceContent({
            roamingNetworkId: 'rn1',
            sourceEpoch: 1,
            targetEpoch: 2,
            sequence: 1,
            previousRecordDigest: shaHex('sha512', canonicalJSONBytes(er384Unsigned)),
            hashAlgorithm: 'sha512',
            signatureAlgorithms: ['Ed25519', 'ML-DSA-65'],
            checkpoints: [cp0Json],
            createdAt: '2026-08-01T12:12:00.000Z',
        });
        const er512Json: JSONObject = {
            ...er512Unsigned,
            signatures: [
                signEr(
                    er512Unsigned,
                    SignatureRoles.RoamingNetworkOperator,
                    'rn1-RNO',
                    alphaSg.id,
                    ALPHA_SIG.seed,
                    '2026-08-01T12:12:00.000Z',
                ),
                signEr(
                    er512Unsigned,
                    SignatureRoles.RoamingNetworkOperator,
                    'rn1-RNO',
                    betaSg.id,
                    BETA_SIG.seed,
                    '2026-08-01T12:12:00.000Z',
                ),
            ],
        };
        expect(
            verifyCheckpointEvidenceRecord(trustCtx, er512Json, [cp0Json], {
                operator: operatorJson,
                previousRecord: er384Json,
                policy: CLASSICAL,
            }).record.sequence,
        ).toBe(1);

        // As WWCP_POI3 183f5f3 verifies an evidence record (14.13): its signatureAlgorithms name a post-quantum algorithm ...
        const edOnly = buildCheckpointEvidenceContent({
            roamingNetworkId: 'rn1',
            sourceEpoch: 1,
            targetEpoch: 2,
            sequence: 0,
            hashAlgorithm: 'sha512',
            signatureAlgorithms: ['Ed25519'],
            checkpoints: [cp0Json],
            createdAt: '2026-08-01T12:10:00.000Z',
        });
        expect(() =>
            verifyCheckpointEvidenceRecord(
                trustCtx,
                {
                    ...edOnly,
                    signatures: [
                        signEr(edOnly, SignatureRoles.Witness, 'WITNESS-1', wit1Key.id, WIT_1.seed, '2026-08-01T12:10:00.000Z'),
                    ],
                },
                [cp0Json],
                { policy: CLASSICAL },
            ),
        ).toThrow(
            'Checkpoint evidence record signatureAlgorithms must name a post-quantum algorithm (ML-DSA-44, ML-DSA-44-Ed25519, ML-DSA-65, ML-DSA-87)!',
        );

        // ... the verifier refuses a record naming none of the algorithms it accepts, listed in their ordinal order ...
        expect(() =>
            verifyCheckpointEvidenceRecord(trustCtx, er0Json, [cp0Json], {
                operator: operatorJson,
                policy: { acceptedAlgorithms: ['ML-DSA-87', 'ES256'] },
            }),
        ).toThrow('Checkpoint evidence record accepts none of the signature algorithms of the verifier (ES256, ML-DSA-87)!');

        // ... and counts only signatures of the algorithms it accepts, by default ML-DSA-65 and ML-DSA-87: the Ed25519 quorum
        // of the operator and its Ed25519 witness are passed over.
        expect(CHECKPOINT_EVIDENCE_DEFAULT_ACCEPTED_ALGORITHMS).toEqual(['ML-DSA-65', 'ML-DSA-87']);
        expect(() => verifyCheckpointEvidenceRecord(trustCtx, er0Json, [cp0Json], { operator: operatorJson })).toThrow(
            'Checkpoint evidence record carries 0 RNO holder signature(s), requiring 2!',
        );
        expect(() =>
            verifyCheckpointEvidenceRecord(trustCtx, er0Json, [cp0Json], {
                operator: operatorJson,
                policy: {
                    requireOperatorQuorum: false,
                    witnesses: [{ witness: 'WITNESS-1', key: wit1Key }],
                    requiredWitnesses: 1,
                },
            }),
        ).toThrow('Checkpoint evidence record is witnessed by 0 trusted witness(es), requiring 1!');

        // A witness signing with ML-DSA-65 counts by default, besides the Ed25519 signatures it passes over (hybrid).
        const pqWitness = mldsaKey(0x2b);
        const hybrid = {
            ...er0Unsigned,
            signatures: [
                ...(er0Json['signatures'] as JSONObject[]),
                signErML(er0Unsigned, SignatureRoles.Witness, 'WITNESS-PQ', pqWitness, '2026-08-01T12:10:00.000Z'),
            ],
        };
        expect(
            verifyCheckpointEvidenceRecord(trustCtx, hybrid, [cp0Json], {
                operator: operatorJson,
                policy: {
                    requireOperatorQuorum: false,
                    witnesses: [
                        { witness: 'WITNESS-1', key: wit1Key },
                        { witness: 'WITNESS-PQ', key: pqWitness.key },
                    ],
                    requiredWitnesses: 1,
                },
            }),
        ).toMatchObject({ signedByHolders: [], witnessedBy: ['WITNESS-PQ'] });

        // 3. Emergency EpochRecovery when Beta loses its HSM identity key!
        const gammaId = POIPublicKey.parse({ '@id': GAMMA_ID1.id, key: GAMMA_ID1.cose, holder: 'Gamma', notAfter: KEY_EXP });
        const gammaSg = POIPublicKey.parse({
            '@id': GAMMA_SIG.id,
            key: GAMMA_SIG.cose,
            holder: 'Gamma',
            usages: [KeyUsages.Party],
            notAfter: '2026-08-01T12:14:30.000Z',
        });
        const newIds = [alphaId, gammaId].sort((a, b) => (a.id < b.id ? -1 : 1));
        const newKs = signKeyStatement({
            rnId: 'rn1',
            rnoId: 'rn1-RNO',
            keys: newIds,
            minCons: 2,
            signedAt: '2026-08-01T12:14:00.000Z',
            validUntil: T0_EXP,
            signers: [ALPHA_ID1, GAMMA_ID1],
        });
        const newCertA = signSigningCert({
            rnoId: 'rn1-RNO',
            signingKey: alphaSg,
            signedAt: '2026-08-01T12:14:00.000Z',
            signerId: ALPHA_ID1.id,
            signerSeed: ALPHA_ID1.seed,
        });
        const newCertG = signSigningCert({
            rnoId: 'rn1-RNO',
            signingKey: gammaSg,
            signedAt: '2026-08-01T12:14:00.000Z',
            signerId: GAMMA_ID1.id,
            signerSeed: GAMMA_ID1.seed,
        });
        const newCerts = [newCertA, newCertG].sort((a, b) => {
            const ka =
                typeof (a['signingKey'] as JSONObject)['@id'] === 'string'
                    ? ((a['signingKey'] as JSONObject)['@id'] as string)
                    : '';
            const kb =
                typeof (b['signingKey'] as JSONObject)['@id'] === 'string'
                    ? ((b['signingKey'] as JSONObject)['@id'] as string)
                    : '';
            return ka < kb ? -1 : 1;
        });

        const newOperatorJson: JSONObject = {
            '@id': 'rn1-RNO',
            name: { en: 'Operator' },
            created: '2026-01-01T00:00:00.000Z',
            lastChange: '2026-08-01T12:14:00.000Z',
            minConsensus: 2,
            identityKeys: newIds.map(k => without(k.json, '@context')),
            keyStatement: newKs,
            signingKeyCertificates: newCerts,
        };

        const recNetRaw = clone(net1.content);
        recNetRaw['operator'] = newOperatorJson;
        const recNet = RoamingNetwork.parse(recNetRaw);

        const newAnchor = TrustAnchor.fromJSON({
            '@id': 'rn1',
            urls: ['https://poi.example.org/RNs/rn1'],
            keys: newIds.map(k => [k.id]),
            minConsensus: 2,
        });

        const ep2Profiles = EpochProfiles.parse({
            canonicalization: 'styx-canonical-json-v1',
            identificationHash: 'sha512',
            commit: COMMIT_CONTEXT,
            checkpoint: CHECKPOINT_CONTEXT,
            priceStatement: PRICE_STATEMENT_CONTEXT,
            signatureAlgorithms: ['Ed25519'],
        });
        const recGenEtags = recNet.eTags().map((e: ETag) => etagToJSON(e, 'hex'));
        const recGenUnsigned: JSONObject = {
            '@context': COMMIT_CONTEXT,
            roamingNetworkId: 'rn1',
            epoch: 2,
            profiles: ep2Profiles.toJSON(),
            revision: 0,
            eTags: recGenEtags,
        };
        const recGenId = shaHex('sha512', canonicalJSONBytes(recGenUnsigned));
        const recGenJson = { '@id': recGenId, ...recGenUnsigned };
        if (recNet.operator === undefined) throw new Error('Missing operator');
        const newOperatorAsHeld = recNet.operator.json;

        // The genesis of the new epoch signed by holders of newAnchor with the signing keys newOperator certifies (14.14, invariant 3).
        const genesisSignedBy = (
            signers: readonly { readonly key: POIPublicKey; readonly seed: string }[],
            value?: string,
            signedAt = '2026-08-01T12:14:00.000Z',
        ): JSONObject => {
            const unsigned = signers.map(s => ({
                role: SignatureRoles.RoamingNetworkOperator,
                signer: 'rn1-RNO',
                signedAt,
                algorithm: 'Ed25519',
                keyId: s.key.id,
            }));
            const genesis = Commit.parse({
                ...recGenJson,
                signatures: unsigned.map(signature => ({ ...signature, value: 'AA==' })),
            });
            return {
                ...recGenJson,
                signatures: genesis.signatures.map((signature, index) => ({
                    ...unsigned[index],
                    value: value ?? signEd25519(signers[index]?.seed ?? '', genesis.signingBytes(signature)),
                })),
            };
        };
        const ALPHA_AND_GAMMA = [
            { key: alphaSg, seed: ALPHA_SIG.seed },
            { key: gammaSg, seed: GAMMA_SIG.seed },
        ];

        // An epoch recovery of the given genesis, signed by the surviving holder Alpha and both witnesses.
        const recoveryOf = (recoveryGenesis: JSONObject): { readonly content: JSONObject; readonly full: JSONObject } => {
            const recContent: JSONObject = {
                '@context': EPOCH_RECOVERY_CONTEXT,
                roamingNetworkId: 'rn1',
                abandonedEpoch: 1,
                newEpoch: { epoch: 2, profiles: ep2Profiles.toJSON() },
                anchorCheckpoint: {
                    checkpointId: cp0Id,
                    sequence: 0,
                    commitId: c1Id,
                    revision: 1,
                    eTags: etags1,
                },
                newAnchor: without(newAnchor.toJSON(), '@context'),
                recoveryGenesis,
                newOperator: newOperatorAsHeld,
                reason: 'Emergency recovery after loss of Beta HSM key',
                signedAt: '2026-08-01T12:14:00.000Z',
                validUntil: '2026-08-08T12:14:00.000Z',
            };

            const recFull: JSONObject = {
                ...recContent,
                survivingHolderSignatures: [
                    {
                        algorithm: 'Ed25519',
                        keyId: alphaId.id,
                        value: signEd25519(
                            ALPHA_ID1.seed,
                            epochRecoverySurvivingHolderSigningBytes(recContent, 'Ed25519', alphaId.id),
                        ),
                    },
                ],
                witnessSignatures: [
                    {
                        witness: 'WITNESS-1',
                        algorithm: 'Ed25519',
                        keyId: wit1Key.id,
                        signedAt: '2026-08-01T12:14:00.000Z',
                        value: signEd25519(
                            WIT_1.seed,
                            epochRecoveryWitnessSigningBytes(
                                recContent,
                                'WITNESS-1',
                                'Ed25519',
                                wit1Key.id,
                                '2026-08-01T12:14:00.000Z',
                            ),
                        ),
                    },
                    {
                        witness: 'WITNESS-2',
                        algorithm: 'Ed25519',
                        keyId: wit2Key.id,
                        signedAt: '2026-08-01T12:14:00.000Z',
                        value: signEd25519(
                            WIT_2.seed,
                            epochRecoveryWitnessSigningBytes(
                                recContent,
                                'WITNESS-2',
                                'Ed25519',
                                wit2Key.id,
                                '2026-08-01T12:14:00.000Z',
                            ),
                        ),
                    },
                ],
            };
            return { content: recContent, full: recFull };
        };
        const { content: recContent, full: recFull } = recoveryOf(genesisSignedBy(ALPHA_AND_GAMMA));

        const verifiedRec = verifyEpochRecovery(
            oldAnchor,
            recFull,
            cp0Json,
            {
                witnesses: [
                    { witness: 'WITNESS-1', key: wit1Key, organization: 'PTB Metrology' },
                    { witness: 'WITNESS-2', key: wit2Key, organization: 'ADAC Consumer' },
                ],
                oldIdentityKeys: orderedIds,
                requiredAnchorWitnesses: 2,
                requiredRecoveryWitnesses: 2,
                requiredSurvivingHolders: 1,
                at: '2026-08-01T12:15:00.000Z',
            },
            {
                anchorVersion: net1,
                recoveryVersion: recNet,
            },
        );

        expect(verifiedRec.signedByWitnesses).toEqual(['WITNESS-1', 'WITNESS-2']);

        // Anti-Sybil: two witnesses of the SAME organization count as only 1 witness organization!
        expect(() =>
            verifyEpochRecovery(oldAnchor, recFull, cp0Json, {
                witnesses: [
                    { witness: 'WITNESS-1', key: wit1Key, organization: 'SameOrg' },
                    { witness: 'WITNESS-2', key: wit2Key, organization: 'SameOrg' },
                ],
                oldIdentityKeys: orderedIds,
                requiredAnchorWitnesses: 2,
                requiredRecoveryWitnesses: 2,
                requiredSurvivingHolders: 1,
                at: '2026-08-01T12:15:00.000Z',
            }),
        ).toThrow(/organization/i);

        // A witness signature made before the recovery was signed counts for nothing, as in WWCP_POI3.
        const recEarly: JSONObject = {
            ...recFull,
            witnessSignatures: [
                (recFull['witnessSignatures'] as JSONObject[])[0] ?? {},
                {
                    witness: 'WITNESS-2',
                    algorithm: 'Ed25519',
                    keyId: wit2Key.id,
                    signedAt: '2026-08-01T12:13:59.999Z',
                    value: signEd25519(
                        WIT_2.seed,
                        epochRecoveryWitnessSigningBytes(
                            recContent,
                            'WITNESS-2',
                            'Ed25519',
                            wit2Key.id,
                            '2026-08-01T12:13:59.999Z',
                        ),
                    ),
                },
            ],
        };
        expect(() =>
            verifyEpochRecovery(
                oldAnchor,
                recEarly,
                cp0Json,
                {
                    witnesses: [
                        { witness: 'WITNESS-1', key: wit1Key, organization: 'PTB Metrology' },
                        { witness: 'WITNESS-2', key: wit2Key, organization: 'ADAC Consumer' },
                    ],
                    oldIdentityKeys: orderedIds,
                    requiredAnchorWitnesses: 2,
                    requiredRecoveryWitnesses: 2,
                    requiredSurvivingHolders: 1,
                    at: '2026-08-01T12:15:00.000Z',
                },
                {
                    anchorVersion: net1,
                    recoveryVersion: recNet,
                },
            ),
        ).toThrow('Epoch recovery is signed by 1 trusted witness organization(s), requiring 2!');

        // As WWCP_POI3 bee7578 verifies an epoch recovery (14.14, invariants 2 and 3), in its words.
        const policy = {
            witnesses: [
                { witness: 'WITNESS-1', key: wit1Key, organization: 'PTB Metrology' },
                { witness: 'WITNESS-2', key: wit2Key, organization: 'ADAC Consumer' },
            ],
            oldIdentityKeys: orderedIds,
            requiredAnchorWitnesses: 2,
            requiredRecoveryWitnesses: 2,
            requiredSurvivingHolders: 1,
            at: '2026-08-01T12:15:00.000Z',
        };
        const versions = { anchorVersion: net1, recoveryVersion: recNet };
        const verifying =
            (recovery: JSONObject, anchorCheckpoint: JSONObject = cp0Json) =>
            (): unknown =>
                verifyEpochRecovery(oldAnchor, recovery, anchorCheckpoint, policy, versions);

        // Re-sign at the certified key expiry and one millisecond later. The pre-loss
        // checkpoint loses a vote, while one invalid genesis signature invalidates recovery.
        expect(verifying(recFull, signedCheckpoint(cp0Unsigned, '2026-08-01T12:13:00.000Z'))).not.toThrow();
        expect(verifying(recFull, signedCheckpoint(cp0Unsigned, '2026-08-01T12:13:00.001Z'))).toThrow(/1 holder.*pre-loss/);
        expect(verifying(recoveryOf(genesisSignedBy(ALPHA_AND_GAMMA, undefined, '2026-08-01T12:14:30.000Z')).full)).not.toThrow();
        expect(verifying(recoveryOf(genesisSignedBy(ALPHA_AND_GAMMA, undefined, '2026-08-01T12:14:30.001Z')).full)).toThrow(
            /not valid at its signedAt/,
        );
        // Both versions are required, so that the recovery is checked to change the operator only.
        expect(() => verifyEpochRecovery(oldAnchor, recFull, cp0Json, policy)).toThrow(
            'Epoch recovery requires both anchorVersion and recoveryVersion!',
        );
        expect(() => verifyEpochRecovery(oldAnchor, recFull, cp0Json, policy, { anchorVersion: net1 })).toThrow(
            'Epoch recovery requires both anchorVersion and recoveryVersion!',
        );

        // Witnesses alone make no anchor: the anchor checkpoint carries the quorum of the operator before the loss.
        const cp0Without = (keyIds: readonly string[]): JSONObject => ({
            ...cp0Json,
            signatures: (cp0Json['signatures'] as JSONObject[]).filter(
                signature => !keyIds.includes(signature['keyId'] as string),
            ),
        });
        expect(verifying(recFull, cp0Without([alphaSg.id, betaSg.id]))).toThrow(
            'Anchor checkpoint carries roamingNetworkOperator signatures of 0 holder(s) of the pre-loss trust anchor, requiring 2!',
        );
        expect(verifying(recFull, cp0Without([betaSg.id]))).toThrow(
            'Anchor checkpoint carries roamingNetworkOperator signatures of 1 holder(s) of the pre-loss trust anchor, requiring 2!',
        );

        // The genesis carries the quorum of newAnchor: its holders confirm the content the new epoch starts with.
        expect(verifying(recoveryOf(recGenJson).full)).toThrow(
            'Recovery genesis carries roamingNetworkOperator signatures of 0 holder(s) of newAnchor, requiring 2!',
        );
        expect(verifying(recoveryOf(genesisSignedBy([{ key: alphaSg, seed: ALPHA_SIG.seed }])).full)).toThrow(
            'Recovery genesis carries roamingNetworkOperator signatures of 1 holder(s) of newAnchor, requiring 2!',
        );

        // Every roamingNetworkOperator signature of the genesis must count: one by a key newOperator does not certify, or
        // one that does not verify, refuses the recovery.
        expect(verifying(recoveryOf(genesisSignedBy([...ALPHA_AND_GAMMA, { key: betaSg, seed: BETA_SIG.seed }])).full)).toThrow(
            `Invalid roamingNetworkOperator signature of the recovery genesis by '${betaSg.id}': its key '${betaSg.id}' is not certified by the operator!`,
        );
        expect(
            verifying(
                recoveryOf(
                    genesisSignedBy(ALPHA_AND_GAMMA, signEd25519(ALPHA_SIG.seed, new TextEncoder().encode('another input'))),
                ).full,
            ),
        ).toThrow(`Invalid roamingNetworkOperator signature of the recovery genesis by '${alphaSg.id}': it does not verify!`);

        // As WWCP_POI3 943a2ba reads it (14.14, invariant 1): newOperator signs in the algorithms of the new epoch.
        const pqProfiles = EpochProfiles.parse({ ...ep2Profiles.toJSON(), signatureAlgorithms: ['ML-DSA-65'] });
        const pqGenesis = Commit.genesisOf('rn1', recGenEtags, { number: 2, profiles: pqProfiles });
        expect(() =>
            EpochRecovery.parse({
                ...recFull,
                newEpoch: { epoch: 2, profiles: pqProfiles.toJSON() },
                recoveryGenesis: pqGenesis.json,
            }),
        ).toThrow("Epoch recovery newOperator keyStatement signature algorithm 'Ed25519' is not permitted by newEpoch!");
    });
});
