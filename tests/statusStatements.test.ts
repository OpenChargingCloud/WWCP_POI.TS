import { createHash, createPrivateKey, sign } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { asText, defined, readJSON } from './helpers.ts';
import { specification } from './conformance.ts';

import { without } from '../src/json/value.ts';
import { checkCheckpointPriceStatements } from '../src/proofs/priceStatement.ts';
import { checkCheckpointStatusStatements } from '../src/proofs/statusStatement.ts';

import {
    ATTESTATION_CONTEXT,
    CHECKPOINT_CONTEXT,
    CHECKPOINT_SIGNATURE_CONTEXT,
    Checkpoint,
    EpochProfiles,
    KeyUsages,
    POIClient,
    POIPublicKey,
    PRICE_STATEMENT_CONTEXT,
    PriceStatement,
    PriceStatementProof,
    PROOF_CONTEXT,
    RoamingNetwork,
    SIGNING_KEY_CERTIFICATE_CONTEXT,
    STATUS_RESERVATION_CONTEXT,
    STATUS_STATEMENT_CONTEXT,
    STATUS_STATEMENT_PROOF_CONTEXT,
    StatusReservation,
    StatusStatement,
    StatusStatementProof,
    TrustAnchor,
    auditPath,
    canonicalJSON,
    canonicalJSONBytes,
    clone,
    etagToJSON,
    hash,
    leafHash,
    merkleRootOfLeafHashes,
    parseJSON,
    priceStatementsRoot,
    skeleton,
    statusStatementsRoot,
    toHex,
    verifyChargingStation,
    verifyCheckpointPriceStatements,
    verifyPriceStatementChain,
    verifyPriceStatements,
    verifyCheckpointStatusStatements,
    verifyStatusAvailability,
    verifyStatusStatementChain,
    verifyStatusStatements,
    type JSONObject,
    type JSONValue,
} from '../src/index.ts';

const keyFromSpec = (prefix: string): { id: string; cose: string; seed: string } => {
    const vector = defined(
        specification.signatures.find(item => item.keyId.startsWith(prefix)),
        `Key ${prefix}`,
    );
    return { id: vector.keyId, cose: vector.coseKey, seed: defined(vector.privateSeed, `Seed ${prefix}`) };
};

const CPO_STATUS_KEY = keyFromSpec('06c3b3e2');
const CPO_PRICE_KEY = keyFromSpec('ea671729');
const RNO_ALPHA_ID = keyFromSpec('1ef48003');
const RNO_ALPHA_SIGN = keyFromSpec('8cb46c0f');
const WITNESS_KEY = keyFromSpec('a287cebc');

type SpecKey = ReturnType<typeof keyFromSpec>;

const signEd25519 = (seed: string, bytes: Uint8Array): string =>
    sign(
        null,
        bytes,
        createPrivateKey({
            key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(seed, 'hex')]),
            format: 'der',
            type: 'pkcs8',
        }),
    ).toString('base64');

const sha256Hex = (text: string): string => createHash('sha256').update(text, 'utf8').digest('hex');

function makeStatementJSON(
    signerKey: SpecKey,
    fields: {
        roamingNetworkId?: string;
        entityType?: string;
        entityId?: string;
        status: string;
        adminStatus?: string;
        reservation?: JSONObject;
        validFrom: string;
        validUntil?: string;
        sequence: number;
        previous?: string;
        after?: string;
        signer?: string;
        signedAt: string;
    },
): JSONObject {
    const unsigned: JSONObject = {
        '@context': STATUS_STATEMENT_CONTEXT,
        roamingNetworkId: fields.roamingNetworkId ?? 'QA',
        entityType: fields.entityType ?? 'EVSE',
        entityId: fields.entityId ?? 'DE*GEF*E2*1',
        status: fields.status,
        ...(fields.adminStatus !== undefined ? { adminStatus: fields.adminStatus } : {}),
        ...(fields.reservation !== undefined ? { reservation: fields.reservation } : {}),
        validFrom: fields.validFrom,
        ...(fields.validUntil !== undefined ? { validUntil: fields.validUntil } : {}),
        sequence: fields.sequence,
        ...(fields.previous !== undefined ? { previous: fields.previous } : {}),
        ...(fields.after !== undefined ? { after: fields.after } : {}),
        role: 'chargingStationOperator',
        signer: fields.signer ?? 'DE*GEF',
        signedAt: fields.signedAt,
        algorithm: 'Ed25519',
        keyId: signerKey.id,
    };

    return {
        ...unsigned,
        value: signEd25519(signerKey.seed, canonicalJSONBytes(unsigned)),
    };
}

function buildStationFixture(cpoStatusNotAfter?: string): {
    anchor: TrustAnchor;
    proofJSON: JSONObject;
    rnoSignKey: SpecKey;
    witnessKey: POIPublicKey;
} {
    const netJSON = clone(readJSON('published/QA.json') as JSONObject);
    delete netJSON['eTags'];

    const cpoList = netJSON['chargingStationOperators'] as JSONObject[];
    const gef = defined(cpoList.find(op => op['@id'] === 'DE*GEF'));
    gef['signingKeys'] = [
        {
            '@id': CPO_STATUS_KEY.id,
            key: CPO_STATUS_KEY.cose,
            ...(cpoStatusNotAfter !== undefined ? { notAfter: cpoStatusNotAfter } : {}),
            usages: [KeyUsages.StatusStatements],
        },
        {
            '@id': CPO_PRICE_KEY.id,
            key: CPO_PRICE_KEY.cose,
            usages: [KeyUsages.PriceStatements],
        },
    ].sort((a, b) => (asText(a['@id']) < asText(b['@id']) ? -1 : 1));

    const idKeyObj: JSONObject = { '@id': RNO_ALPHA_ID.id, key: RNO_ALPHA_ID.cose, holder: 'Alpha' };
    const ksContent: JSONObject = {
        '@context': 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/keyStatement/v3',
        roamingNetworkId: 'QA',
        roamingNetworkOperatorId: 'OCC',
        identityKeys: [idKeyObj],
        minConsensus: 1,
        signedAt: '2026-10-20T00:00:00.000Z',
        validUntil: '2026-11-20T00:00:00.000Z',
    };
    const ksSigInput: JSONObject = {
        ...ksContent,
        algorithm: 'Ed25519',
        keyId: RNO_ALPHA_ID.id,
    };
    const keyStatement: JSONObject = {
        ...ksContent,
        signatures: [
            {
                algorithm: 'Ed25519',
                keyId: RNO_ALPHA_ID.id,
                value: signEd25519(RNO_ALPHA_ID.seed, canonicalJSONBytes(ksSigInput)),
            },
        ],
    };

    const certUnsigned: JSONObject = {
        '@context': SIGNING_KEY_CERTIFICATE_CONTEXT,
        roamingNetworkOperatorId: 'OCC',
        signingKey: {
            '@id': RNO_ALPHA_SIGN.id,
            key: RNO_ALPHA_SIGN.cose,
            holder: 'Alpha',
        },
        signedAt: '2026-10-20T00:00:00.000Z',
        algorithm: 'Ed25519',
        keyId: RNO_ALPHA_ID.id,
    };
    const certSigned: JSONObject = {
        ...certUnsigned,
        value: signEd25519(RNO_ALPHA_ID.seed, canonicalJSONBytes(certUnsigned)),
    };

    netJSON['operator'] = {
        '@id': 'OCC',
        name: { en: 'Open Charging Cloud' },
        keyStatement: without(keyStatement, '@context'),
        signingKeyCertificates: [without(certSigned, '@context')],
        identityKeys: [idKeyObj],
        created: '2026-10-01T00:00:00.000Z',
        lastChange: '2026-10-20T00:00:00.000Z',
    };

    const net = RoamingNetwork.parse(netJSON);
    const eff = net.effectiveContent;
    const rootSkel = skeleton(eff, 'roamingNetwork', 'sha256');
    const operators = eff['chargingStationOperators'] as JSONObject[];
    const op0 = defined(operators[0]);
    const pools = op0['chargingPools'] as JSONObject[];
    const p2Index = pools.findIndex(p => (p['chargingStations'] as JSONObject[]).some(s => s['@id'] === 'DE*GEF*S2'));
    const p2 = defined(pools[p2Index]);
    const stations = p2['chargingStations'] as JSONObject[];
    const s2Index = stations.findIndex(s => s['@id'] === 'DE*GEF*S2');
    const s2 = defined(stations[s2Index]);

    const poolSkel = skeleton(p2, 'chargingPool', 'sha256');
    poolSkel['chargingStations'] = {
        '@size': stations.length,
        '@leaves': [
            {
                '@index': s2Index,
                '@auditPath': auditPath(
                    'sha256',
                    stations.map(st => leafHash('sha256', canonicalJSONBytes(skeleton(st, 'chargingStation', 'sha256')))),
                    s2Index,
                ).map(b => Buffer.from(b).toString('hex')),
                '@entity': s2,
            },
        ],
    };

    const opSkel = skeleton(op0, 'chargingStationOperator', 'sha256');
    opSkel['chargingTariffs'] = defined(op0['chargingTariffs']);
    opSkel['chargingPools'] = {
        '@size': pools.length,
        '@leaves': [
            {
                '@index': p2Index,
                '@auditPath': auditPath(
                    'sha256',
                    pools.map(pl => leafHash('sha256', canonicalJSONBytes(skeleton(pl, 'chargingPool', 'sha256')))),
                    p2Index,
                ).map(b => Buffer.from(b).toString('hex')),
                '@entity': poolSkel,
            },
        ],
    };

    rootSkel['chargingStationOperators'] = {
        '@size': operators.length,
        '@leaves': [
            {
                '@index': 0,
                '@auditPath': auditPath(
                    'sha256',
                    operators.map(o => leafHash('sha256', canonicalJSONBytes(skeleton(o, 'chargingStationOperator', 'sha256')))),
                    0,
                ).map(b => Buffer.from(b).toString('hex')),
                '@entity': opSkel,
            },
        ],
    };

    const eTag = net.effectiveTreeETag('sha256');
    const commitId = 'a'.repeat(64);
    const attUnsigned: JSONObject = {
        '@context': ATTESTATION_CONTEXT,
        roamingNetworkId: 'QA',
        commitId,
        revision: 1,
        eTag: etagToJSON(eTag),
        role: 'roamingNetworkOperator',
        signer: 'OCC',
        signedAt: '2026-10-20T09:55:00.000Z',
        validUntil: '2026-10-20T12:00:00.000Z',
        algorithm: 'Ed25519',
        keyId: RNO_ALPHA_SIGN.id,
    };
    const attestation: JSONObject = {
        ...attUnsigned,
        value: signEd25519(RNO_ALPHA_SIGN.seed, canonicalJSONBytes(attUnsigned)),
    };

    const proofJSON: JSONObject = {
        '@context': PROOF_CONTEXT,
        hashAlgorithm: 'sha256',
        commitId,
        revision: 1,
        roamingNetwork: rootSkel,
        attestations: [attestation],
    };

    const anchor = TrustAnchor.create('QA', ['https://poi.example.org/RNs/QA'], [[RNO_ALPHA_ID.id]], 1);

    const witnessKey = POIPublicKey.parse({
        '@id': WITNESS_KEY.id,
        key: WITNESS_KEY.cose,
    });

    return { anchor, proofJSON, rnoSignKey: RNO_ALPHA_SIGN, witnessKey };
}

function buildCheckpointWithStatusStatements(
    statements: readonly StatusStatement[],
    rnoSignKey: SpecKey,
    createdAt: string,
    witnessSigner?: { name: string; key: SpecKey },
): {
    checkpoint: Checkpoint;
    proofs: StatusStatementProof[];
} {
    const ordered = [...statements].sort(
        (a, b) =>
            (a.entityType < b.entityType ? -1 : a.entityType > b.entityType ? 1 : 0) ||
            (a.entityId < b.entityId ? -1 : a.entityId > b.entityId ? 1 : 0) ||
            a.sequence - b.sequence,
    );

    const { root, size } = statusStatementsRoot(ordered, 'sha256');
    const checkpoint = signedCheckpoint(
        { statusStatements: { '@merkleRoot': toHex(root), '@size': size } },
        rnoSignKey,
        createdAt,
        witnessSigner,
    );
    const leafHashes = ordered.map(s => leafHash('sha256', s.digest()));
    const proofs = ordered.map((s, idx) =>
        StatusStatementProof.parse({
            '@context': STATUS_STATEMENT_PROOF_CONTEXT,
            checkpointId: checkpoint.id,
            statusStatement: s.json,
            '@index': idx,
            '@size': ordered.length,
            '@auditPath': auditPath('sha256', leafHashes, idx).map(b => toHex(b)),
        }),
    );

    return { checkpoint, proofs };
}

function signedCheckpoint(
    trees: JSONObject,
    rnoSignKey: SpecKey,
    createdAt: string,
    witnessSigner?: { name: string; key: SpecKey },
): Checkpoint {
    const commitLeaf = leafHash(
        'sha256',
        canonicalJSONBytes({ commitId: 'a'.repeat(64), eTags: [['effectiveTree', 'sha256', 'b'.repeat(64)]], revision: 1 }),
    );
    const commitsMerkle = toHex(merkleRootOfLeafHashes('sha256', [commitLeaf]));

    const content: JSONObject = {
        '@context': CHECKPOINT_CONTEXT,
        roamingNetworkId: 'QA',
        epoch: 1,
        sequence: 0,
        commitId: 'a'.repeat(64),
        revision: 1,
        eTags: [['effectiveTree', 'sha256', 'hex', 'b'.repeat(64)]],
        commits: { '@merkleRoot': commitsMerkle, '@size': 1 },
        ...trees,
        createdAt,
    };

    const cpId = toHex(hash('sha256', canonicalJSONBytes(content)));
    const cpWithId: JSONObject = { '@id': cpId, ...content };

    const makeCpSig = (role: string, signer: string | undefined, key: SpecKey): JSONObject => {
        const sigFields: JSONObject = {
            '@context': CHECKPOINT_SIGNATURE_CONTEXT,
            algorithm: 'Ed25519',
            keyId: key.id,
            role,
            signedAt: createdAt,
            ...(signer !== undefined ? { signer } : {}),
            checkpoint: cpWithId,
        };
        return {
            role,
            ...(signer !== undefined ? { signer } : {}),
            signedAt: createdAt,
            algorithm: 'Ed25519',
            keyId: key.id,
            value: signEd25519(key.seed, canonicalJSONBytes(sigFields)),
        };
    };

    const signatures: JSONObject[] = [makeCpSig('roamingNetworkOperator', 'OCC', rnoSignKey)];
    if (witnessSigner !== undefined) signatures.push(makeCpSig('witness', witnessSigner.name, witnessSigner.key));

    return Checkpoint.parse({ ...cpWithId, signatures });
}

describe('Operational status statements, reservation commitments and AFIR availability verification (12.6, 14.11)', () => {
    it('parses and verifies CPO-signed status statements and privacy-preserving reservations while refusing invalid shapes', () => {
        const commitment = sha256Hex('salt-01:DE-EMP-CONTRACT-99');
        const resJSON: JSONObject = {
            reservationId: 'RES-2026-0042',
            expiresAt: '2026-10-20T10:30:00.000Z',
            eMobilityProviderId: 'DE-EMP',
            holderCommitment: commitment,
        };

        const standalone = StatusReservation.parse({ '@context': STATUS_RESERVATION_CONTEXT, ...resJSON });
        expect(standalone.reservationId).toBe('RES-2026-0042');
        expect(standalone.holderCommitment).toBe(commitment);

        const s0JSON = makeStatementJSON(CPO_STATUS_KEY, {
            status: 'reserved',
            adminStatus: 'operational',
            reservation: resJSON,
            signedAt: '2026-10-20T09:59:58.000Z',
            validFrom: '2026-10-20T10:00:00.000Z',
            validUntil: '2026-10-20T10:30:00.000Z',
            sequence: 0,
        });

        const s0 = StatusStatement.parse(s0JSON);
        expect(s0.status).toBe('reserved');
        expect(s0.isUsable).toBe(true);
        expect(s0.reservation?.eMobilityProviderId).toBe('DE-EMP');

        // Refuses reservation when status !== 'reserved'
        expect(() => StatusStatement.parse({ ...s0JSON, status: 'available' })).toThrow(/reserved/u);

        // Refuses embedded @context on reservation
        expect(() =>
            StatusStatement.parse({
                ...s0JSON,
                reservation: { '@context': STATUS_RESERVATION_CONTEXT, ...resJSON },
            }),
        ).toThrow(/@context/u);

        // Refuses EVSE-only status on ChargingStation
        expect(() =>
            StatusStatement.parse(
                makeStatementJSON(CPO_STATUS_KEY, {
                    entityType: 'ChargingStation',
                    entityId: 'DE*GEF*S2',
                    status: 'doorNotClosed',
                    signedAt: '2026-10-20T10:00:00.000Z',
                    validFrom: '2026-10-20T10:00:00.000Z',
                    sequence: 0,
                }),
            ),
        ).toThrow(/Missing or invalid operational status of the \w+ status statement!/u);

        // Refuses key restricted to priceStatements
        const priceOnlyKey = POIPublicKey.parse({
            '@id': CPO_STATUS_KEY.id,
            key: CPO_STATUS_KEY.cose,
            usages: [KeyUsages.PriceStatements],
        });
        expect(() => s0.verify('QA', 'DE*GEF', [priceOnlyKey])).toThrow(/statusStatements/u);
    });

    it('refuses a status statement more than 1,000,000 beyond the one before, before the chain is followed', () => {
        const { anchor, proofJSON } = buildStationFixture('2026-10-20T10:55:00.000Z');
        const station = verifyChargingStation(anchor, proofJSON, { evseId: 'DE*GEF*E2*1', at: '2026-10-20T10:30:00.000Z' });
        const first = StatusStatement.parse(
            makeStatementJSON(CPO_STATUS_KEY, {
                status: 'available',
                adminStatus: 'operational',
                signedAt: '2026-10-20T10:00:00.000Z',
                validFrom: '2026-10-20T10:00:00.000Z',
                sequence: 0,
            }),
        );
        const after = (sequence: number): StatusStatement =>
            StatusStatement.parse(
                makeStatementJSON(CPO_STATUS_KEY, {
                    status: 'charging',
                    adminStatus: 'operational',
                    signedAt: '2026-10-20T10:10:00.000Z',
                    validFrom: '2026-10-20T10:10:00.000Z',
                    sequence,
                    previous: first.digestHex(),
                }),
            );
        const at = { at: '2026-10-20T10:20:00.000Z' };

        // A contiguous chain holds; within 1,000,000 a statement that does not follow is refused by the chain (12.6).
        expect(verifyStatusStatements(station, [first, after(1)], at).get('EVSE:DE*GEF*E2*1')?.statement.sequence).toBe(1);
        expect(() => verifyStatusStatements(station, [first, after(1_000_000)], at)).toThrow(
            "The status statement 1000000 of the EVSE 'DE*GEF*E2*1' does not follow the one before!",
        );
        // Beyond it, refused before the chain is followed, in the words of WWCP_POI3 (P7).
        expect(() => verifyStatusStatements(station, [after(1_000_001), first], at)).toThrow(
            "The status statement 1000001 of the EVSE 'DE*GEF*E2*1' lies more than 1000000 beyond the one before, 0!",
        );
    });

    it('verifies point-in-time status, checkpoint inclusion proofs, AFIR availability windows, key expiry clamping and POIClient', async () => {
        const { anchor, proofJSON, rnoSignKey, witnessKey } = buildStationFixture('2026-10-20T10:55:00.000Z');
        const station = verifyChargingStation(anchor, proofJSON, {
            evseId: 'DE*GEF*E2*1',
            at: '2026-10-20T10:30:00.000Z',
        });

        // Window [10:00, 11:00) (60m = 3,600,000 ms), CPO key expires at 10:55!
        // s0: [10:00, 10:20) available / operational        -> 20m UP
        // s1: [10:20, 10:35) reserved  / operational        -> 15m UP
        // s2: [10:35, 10:45) outOfOrder / operational       -> 10m DOWN (validUntil 10:45)
        // gap:[10:45, 10:50)                                ->  5m UNKNOWN
        // s3: [10:50, +inf)  charging  / operational, clamped at key.notAfter 10:55! -> 5m UP + [10:55, 11:00) 5m UNKNOWN!
        // Total: UP = 40m (2,400,000 ms = 6666 bps), DOWN = 10m (600,000 ms), UNKNOWN = 10m (600,000 ms).
        const s0 = StatusStatement.parse(
            makeStatementJSON(CPO_STATUS_KEY, {
                status: 'available',
                adminStatus: 'operational',
                signedAt: '2026-10-20T10:00:00.000Z',
                validFrom: '2026-10-20T10:00:00.000Z',
                sequence: 0,
            }),
        );
        const s1 = StatusStatement.parse(
            makeStatementJSON(CPO_STATUS_KEY, {
                status: 'reserved',
                adminStatus: 'operational',
                reservation: { reservationId: 'RES-99', holderCommitment: sha256Hex('secret-token') },
                signedAt: '2026-10-20T10:20:00.000Z',
                validFrom: '2026-10-20T10:20:00.000Z',
                validUntil: '2026-10-20T10:35:00.000Z',
                sequence: 1,
                previous: s0.digestHex(),
            }),
        );
        const s2 = StatusStatement.parse(
            makeStatementJSON(CPO_STATUS_KEY, {
                status: 'outOfOrder',
                adminStatus: 'operational',
                signedAt: '2026-10-20T10:35:00.000Z',
                validFrom: '2026-10-20T10:35:00.000Z',
                validUntil: '2026-10-20T10:45:00.000Z',
                sequence: 2,
                previous: s1.digestHex(),
            }),
        );
        const s3 = StatusStatement.parse(
            makeStatementJSON(CPO_STATUS_KEY, {
                status: 'charging',
                adminStatus: 'operational',
                signedAt: '2026-10-20T10:50:00.000Z',
                validFrom: '2026-10-20T10:50:00.000Z',
                sequence: 3,
                previous: s2.digestHex(),
            }),
        );

        verifyStatusStatementChain([s0, s1, s2, s3]);

        const { checkpoint, proofs } = buildCheckpointWithStatusStatements(
            [s0, s1, s2, s3],
            rnoSignKey,
            '2026-10-20T10:52:00.000Z',
            { name: 'witness-de-1', key: WITNESS_KEY },
        );
        verifyCheckpointStatusStatements(checkpoint, [s3, s1, s0, s2]);
        for (const p of proofs) p.verify(checkpoint);

        // Point-in-time at 10:25 -> reserved (s1)
        const at25 = verifyStatusStatements(station, [s0, s1, s2, s3], { at: '2026-10-20T10:25:00.000Z' });
        expect(at25.get('EVSE:DE*GEF*E2*1')?.statement.status).toBe('reserved');
        expect(at25.get('EVSE:DE*GEF*E2*1')?.statement.reservation?.reservationId).toBe('RES-99');

        // Point-in-time at 10:57 (after signing key expired at 10:55!) -> inactive!
        const at57 = verifyStatusStatements(station, [s0, s1, s2, s3], { at: '2026-10-20T10:57:00.000Z' });
        expect(at57.has('EVSE:DE*GEF*E2*1')).toBe(false);

        // Windowed AFIR audit with checkpoint + witness quorum
        const audit = verifyStatusAvailability({
            station,
            entityType: 'EVSE',
            entityId: 'DE*GEF*E2*1',
            windowStart: '2026-10-20T10:00:00.000Z',
            windowEnd: '2026-10-20T11:00:00.000Z',
            statements: [s0, s1, s2, s3],
            checkpoints: [checkpoint],
            proofs,
            policy: {
                minimumAvailabilityBasisPoints: 6600,
                requireCheckpoints: true,
                witnesses: [{ witness: 'witness-de-1', key: witnessKey }],
                requiredWitnesses: 1,
            },
        });

        expect(audit.totalMs).toBe(3_600_000);
        expect(audit.upMs).toBe(2_400_000);
        expect(audit.downMs).toBe(600_000);
        expect(audit.unknownMs).toBe(600_000);
        expect(audit.availabilityBasisPoints).toBe(6666);
        expect(audit.meetsTarget).toBe(true);
        expect(audit.witnessedBy).toEqual(['witness-de-1']);
        expect(audit.timeline).toHaveLength(6);

        const window = {
            station,
            entityType: 'EVSE' as const,
            entityId: 'DE*GEF*E2*1',
            windowStart: Date.parse('2026-10-20T10:00:00.000Z'),
            windowEnd: Date.parse('2026-10-20T11:00:00.000Z'),
            statements: [s0, s1, s2, s3],
        };
        for (const [minimumAvailabilityBasisPoints, requireCompleteCoverage, expected] of [
            [6666, false, true],
            [6667, false, false],
            [0, true, false],
            [10000, false, false],
        ] as const) {
            const result = verifyStatusAvailability({
                ...window,
                policy: { minimumAvailabilityBasisPoints, requireCompleteCoverage },
            });
            expect(result.upMs + result.downMs + result.unknownMs).toBe(result.totalMs);
            expect(result.meetsTarget).toBe(expected);
        }
        for (const windowEnd of [NaN, Infinity, window.windowStart + 0.5])
            expect(() => verifyStatusAvailability({ ...window, windowEnd })).toThrow(/integer milliseconds/);
        for (const field of ['windowStart', 'windowEnd'])
            expect(() => verifyStatusAvailability({ ...window, [field]: undefined })).toThrow(/integer milliseconds/);
        expect(() =>
            verifyStatusAvailability({
                ...window,
                policy: { revocations: [{ keyId: s0.keyId, invalidFrom: undefined as unknown as number }] },
            }),
        ).toThrow(/compromise time/);
        for (const field of ['requireCheckpoints', 'requireCompleteCoverage'])
            expect(() => verifyStatusAvailability({ ...window, policy: { [field]: 'true' } })).toThrow(/policy flag/);
        expect(() =>
            verifyStatusAvailability({ ...window, policy: { revocations: [{ keyId: s0.keyId, invalidFrom: NaN }] } }),
        ).toThrow(/compromise time/);

        // Sequence gap is refused!
        expect(() =>
            verifyStatusAvailability({
                station,
                entityType: 'EVSE',
                entityId: 'DE*GEF*E2*1',
                windowStart: '2026-10-20T10:00:00.000Z',
                windowEnd: '2026-10-20T11:00:00.000Z',
                statements: [s0, s1, s3],
            }),
        ).toThrow(/follow/u);

        // POIClient.statusStatements end-to-end
        const client = new POIClient(anchor, {
            fetch: async (url: string): Promise<{ ok: boolean; status: number; text(): Promise<string> }> => {
                await Promise.resolve();
                let payload: JSONValue;
                if (url.endsWith('/EVSEs/DE*GEF*E2*1/proof')) payload = proofJSON;
                else if (url.endsWith('/EVSEs/DE*GEF*E2*1/statusStatements'))
                    payload = parseJSON(canonicalJSON({ statusStatements: [s0.json, s1.json] }));
                else return { ok: false, status: 404, text: async (): Promise<string> => Promise.resolve('not found') };

                return {
                    ok: true,
                    status: 200,
                    text: async (): Promise<string> => Promise.resolve(canonicalJSON(payload)),
                };
            },
        });

        const checked = await client.statusStatements({ evseId: 'DE*GEF*E2*1' }, { at: '2026-10-20T10:25:00.000Z' });
        expect(checked.statuses.get('EVSE:DE*GEF*E2*1')?.statement.status).toBe('reserved');
    });
});

const start = '2026-10-20T10:00:00.000Z';
const end = '2026-10-20T10:30:00.000Z';

function price(fields: JSONObject = {}): PriceStatement {
    const unsigned: JSONObject = {
        '@context': PRICE_STATEMENT_CONTEXT,
        roamingNetworkId: 'QA',
        entityType: 'EVSE',
        entityId: 'DE*GEF*E2*1',
        priceStatus: { prices: [] },
        validFrom: start,
        sequence: 0,
        role: 'chargingStationOperator',
        signer: 'DE*GEF',
        signedAt: start,
        algorithm: 'Ed25519',
        keyId: CPO_PRICE_KEY.id,
        ...fields,
    };
    return PriceStatement.parse({ ...unsigned, value: signEd25519(CPO_PRICE_KEY.seed, canonicalJSONBytes(unsigned)) });
}

function priceStation(): ReturnType<typeof verifyChargingStation> {
    const { anchor, proofJSON } = buildStationFixture();
    return verifyChargingStation(anchor, proofJSON, { evseId: 'DE*GEF*E2*1', at: start });
}

it('authenticates empty and contextual multi-tariff prices and binds EVSE prices to the proven tariffs', () => {
    const station = priceStation();
    const elements = parseJSON(
        '[{"priceComponents":[{"type":"ENERGY","price":0.123456789012345678,"stepSize":1}]},{"priceComponents":[{"type":"FLAT","price":1}]}]',
    );
    const ac = { chargingTariffId: 'DE*GEF*T_AC', elements };
    const dc = {
        ...ac,
        chargingTariffId: 'DE*GEF*T_DC',
        '@context': 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/chargingTariffPrices/v1',
    };
    const priceStatus = {
        '@context': 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/chargingPrices/v1',
        prices: [ac, dc],
    };
    const multi = price({ entityType: 'ChargingStation', entityId: 'DE*GEF*S2', priceStatus });
    expect(canonicalJSON(multi.prices)).toContain('0.123456789012345678');
    expect(verifyPriceStatements(station, [multi.json, price().json], { at: start }).size).toBe(2);
    const single = price({ priceStatus: { prices: [ac] } });
    expect(verifyPriceStatements(station, [single.json], { at: start }).size).toBe(1);
    expect(() => verifyPriceStatements(station, [price({ priceStatus }).json], { at: start })).toThrow(/not one of its own/u);
    expect(() => price({ priceStatus: { prices: [ac, { ...ac, chargingTariffId: 'DE*GEF*T_ac' }] } })).toThrow(/only once/u);
});

it('checks adjacent price digests and split views even for unordered or replayed input', () => {
    const station = priceStation();
    const first = price();
    const next = price({ sequence: 1, previous: first.digestHex() });
    const check = (...items: PriceStatement[]): string | undefined =>
        verifyPriceStatements(
            station,
            items.map(item => item.json),
            { at: start },
        ).get('EVSE:DE*GEF*E2*1')?.digest;
    expect(check(next, first, first)).toBe(next.digestHex());
    expect(() => check(first, price({ sequence: 1, previous: '0'.repeat(64) }))).toThrow(/does not follow/u);
    expect(() => check(first, price({ validUntil: end }))).toThrow(/split view/u);
});

it('bounds price sequence advances per entity and distinguishes sparse observations from contiguous chains', () => {
    const station = priceStation();
    const at = (sequence: number): PriceStatement => price({ sequence, previous: 'a'.repeat(64) });
    const first = at(7);
    const last = at(1_000_007);
    expect(verifyPriceStatements(station, [first.json, last.json], { at: start }).get('EVSE:DE*GEF*E2*1')?.digest).toBe(
        last.digestHex(),
    );
    expect(() => {
        verifyPriceStatementChain([first, last]);
    }).toThrow(/does not follow/u);
    // In the words of WWCP_POI3 (VerifiedChargingStation, MaxPriceStatementSequenceGap), P7.
    expect(() => verifyPriceStatements(station, [at(1_000_008).json, first.json], { at: start })).toThrow(
        "The price statement 1000008 of the EVSE 'DE*GEF*E2*1' lies more than 1000000 beyond the one before, 7!",
    );
    expect(verifyPriceStatements(station, [at(Number.MAX_SAFE_INTEGER).json], { at: start }).size).toBe(1);
    expect(() => PriceStatement.parse({ ...last.json, sequence: Number.MAX_SAFE_INTEGER + 1 })).toThrow(/sequence/u);
});

it('selects prices on both validity boundaries without reviving an older price after expiry', () => {
    const station = priceStation();
    const initial = price();
    const replacement = price({
        sequence: 1,
        previous: initial.digestHex(),
        validFrom: end,
        validUntil: '2026-10-20T11:00:00.000Z',
    });
    const at = (time: number): number | undefined =>
        verifyPriceStatements(station, [replacement.json, initial.json], { at: time }).get('EVSE:DE*GEF*E2*1')?.statement
            .sequence;
    const until = defined(replacement.validUntil);
    expect(at(initial.validFrom - 1)).toBeUndefined();
    expect(at(replacement.validFrom - 1)).toBe(0);
    expect(at(replacement.validFrom)).toBe(1);
    expect(at(until)).toBe(1);
    expect(at(until + 1)).toBeUndefined();
});

// Independent RFC 9162 recursion, using Node SHA-256 and the explicit order below.
function referenceRoot(leaves: readonly Uint8Array[]): Buffer {
    const hashNode = createHash('sha256');
    if (leaves.length === 0) return hashNode.digest();
    if (leaves.length === 1) return hashNode.update(Buffer.of(0)).update(defined(leaves[0])).digest();
    const split = 2 ** Math.floor(Math.log2(leaves.length - 1));
    return hashNode
        .update(Buffer.of(1))
        .update(referenceRoot(leaves.slice(0, split)))
        .update(referenceRoot(leaves.slice(split)))
        .digest();
}

it('checks every price leaf and rejects extended paths across empty, perfect and uneven checkpoint trees', () => {
    const ordered = [
        price({ entityType: 'ChargingPool', entityId: 'DE*GEF*P1' }),
        price({ entityType: 'ChargingStation', entityId: 'DE*GEF*S2' }),
        price({ sequence: 5, previous: 'a'.repeat(64) }),
    ];
    // Include a two-digit sequence to distinguish numeric ordering from text ordering.
    for (const sequence of [6, 7, 8, 9, 10]) ordered.push(price({ sequence, previous: defined(ordered.at(-1)).digestHex() }));
    ordered.push(price({ entityId: 'DE*GEF*E2*2' }));
    for (let size = 0; size <= ordered.length; size++) {
        const items = ordered.slice(0, size);
        const reversed = [...items].reverse();
        const digests = items.map(s => createHash('sha256').update(s.signingBytes()).digest());
        const root = referenceRoot(digests).toString('hex');
        expect(toHex(priceStatementsRoot(reversed).root)).toBe(root);
        if (size === 0) {
            const empty = signedCheckpoint({}, RNO_ALPHA_SIGN, start);
            expect(empty.priceStatements).toBeUndefined();
            expect(() => {
                verifyCheckpointPriceStatements(empty, []);
            }).toThrow(/names no price/u);
            continue;
        }
        const cp = signedCheckpoint({ priceStatements: { '@merkleRoot': root, '@size': size } }, RNO_ALPHA_SIGN, start);
        verifyCheckpointPriceStatements(cp, reversed);
        expect(() => {
            verifyCheckpointPriceStatements(cp, items.slice(1));
        }).toThrow(/not those/u);
        const hashes = digests.map(digest => leafHash('sha256', digest));
        items.forEach((item, index) => {
            const path = auditPath('sha256', hashes, index).map(h => toHex(h));
            const proof = { checkpointId: cp.id, priceStatement: item.json, '@index': index, '@size': size, '@auditPath': path };
            PriceStatementProof.parse(proof).verify(cp);
            expect(() => {
                PriceStatementProof.parse({ ...proof, '@auditPath': [...path, root] }).verify(cp);
            }).toThrow(/path/u);
        });
    }
});

it('rejects foreign price and status statements even when their own digests match the checkpoint roots', () => {
    for (const roamingNetworkId of ['QA', 'other']) {
        const item = price({ roamingNetworkId });
        const status = StatusStatement.parse(
            makeStatementJSON(CPO_STATUS_KEY, {
                roamingNetworkId,
                status: 'available',
                signedAt: start,
                validFrom: start,
                sequence: 0,
            }),
        );
        const cp = signedCheckpoint(
            {
                priceStatements: { '@merkleRoot': toHex(priceStatementsRoot([item]).root), '@size': 1 },
                statusStatements: { '@merkleRoot': toHex(statusStatementsRoot([status]).root), '@size': 1 },
            },
            RNO_ALPHA_SIGN,
            start,
        );
        if (roamingNetworkId === 'QA') {
            verifyCheckpointPriceStatements(cp, [item]);
            verifyCheckpointStatusStatements(cp, [status]);
        } else {
            // In the words of WWCP_POI3, RoamingNetworkHistory.PriceStatements and .StatusStatements.
            expect(() => {
                verifyCheckpointPriceStatements(cp, [item]);
            }).toThrow(`The price statement ${item.digestHex()} is one of the roaming network 'other'!`);
            expect(() => {
                verifyCheckpointStatusStatements(cp, [status]);
            }).toThrow(`The status statement ${status.digestHex()} is one of the roaming network 'other'!`);
        }
    }
});

it('takes the proof of a statement signed as its checkpoint was made, and refuses that of one signed a millisecond later', () => {
    const later = '2026-10-20T10:00:00.001Z';
    for (const signedAt of [start, later]) {
        const item = price({ signedAt, validFrom: signedAt });
        const status = StatusStatement.parse(
            makeStatementJSON(CPO_STATUS_KEY, { status: 'available', signedAt, validFrom: signedAt, sequence: 0 }),
        );
        const cp = signedCheckpoint(
            {
                priceStatements: { '@merkleRoot': toHex(priceStatementsRoot([item]).root), '@size': 1 },
                statusStatements: { '@merkleRoot': toHex(statusStatementsRoot([status]).root), '@size': 1 },
            },
            RNO_ALPHA_SIGN,
            start,
        );
        const place = { checkpointId: cp.id, '@index': 0, '@size': 1, '@auditPath': [] };
        const ofPrice = PriceStatementProof.parse({ ...place, priceStatement: item.json });
        const ofStatus = StatusStatementProof.parse({
            '@context': STATUS_STATEMENT_PROOF_CONTEXT,
            ...place,
            statusStatement: status.json,
        });
        if (signedAt === start) {
            ofPrice.verify(cp);
            ofStatus.verify(cp);
        } else {
            expect(() => {
                ofPrice.verify(cp);
            }).toThrow('The price statement was signed after the checkpoint naming it!');
            expect(() => {
                ofStatus.verify(cp);
            }).toThrow(`Status statement '${status.digestHex()}' was signed after checkpoint '${cp.id}' was created!`);
        }
    }
});

it('refuses a checkpoint naming a price statement whose algorithm its epoch does not accept, in the words of WWCP_POI3', () => {
    const item = price();
    const cp = signedCheckpoint(
        { priceStatements: { '@merkleRoot': toHex(priceStatementsRoot([item]).root), '@size': 1 } },
        RNO_ALPHA_SIGN,
        start,
    );
    // The first epoch accepts every algorithm of section 4, as do profiles naming none.
    verifyCheckpointPriceStatements(cp, [item]);
    verifyCheckpointPriceStatements(cp, [item], EpochProfiles.FIRST);
    verifyCheckpointPriceStatements(
        cp,
        [item],
        EpochProfiles.parse({ ...EpochProfiles.FIRST.toJSON(), signatureAlgorithms: ['Ed25519', 'ML-DSA-65'] }),
    );
    expect(() => {
        verifyCheckpointPriceStatements(
            cp,
            [item],
            EpochProfiles.parse({ ...EpochProfiles.FIRST.toJSON(), signatureAlgorithms: ['ES256', 'ML-DSA-65'] }),
        );
    }).toThrow(
        `The signature algorithm 'Ed25519' of the price statement ${item.digestHex()} of the checkpoint '${cp.id}' is not one of the epoch 1, ES256, ML-DSA-65!`,
    );
    // Signed after the checkpoint: in the words of WWCP_POI3, naming its digest.
    const late = price({ signedAt: '2026-10-20T10:00:01.000Z', validFrom: '2026-10-20T10:00:01.000Z' });
    const lateCp = signedCheckpoint(
        { priceStatements: { '@merkleRoot': toHex(priceStatementsRoot([late]).root), '@size': 1 } },
        RNO_ALPHA_SIGN,
        start,
    );
    expect(() => {
        verifyCheckpointPriceStatements(lateCp, [late]);
    }).toThrow(`The price statement ${late.digestHex()} was signed after the checkpoint '${lateCp.id}' was made!`);
    // A checkpoint of a later epoch is checked against the profiles of its epoch, which only the caller knows.
    const later: Checkpoint = Object.assign(Object.create(Object.getPrototypeOf(cp) as object) as Checkpoint, cp, { epoch: 2 });
    expect(() => {
        verifyCheckpointPriceStatements(later, [item]);
    }).toThrow(`The profiles of the epoch 2 of the checkpoint '${cp.id}' are not known here!`);
});

it('checks the signatures of the price statements of a checkpoint by the keys of their operators, in the words of WWCP_POI3', () => {
    const item = price();
    const cp = signedCheckpoint(
        { priceStatements: { '@merkleRoot': toHex(priceStatementsRoot([item]).root), '@size': 1 } },
        RNO_ALPHA_SIGN,
        start,
    );
    const key = (fields: JSONObject = {}): POIPublicKey =>
        POIPublicKey.parse({ '@id': CPO_PRICE_KEY.id, key: CPO_PRICE_KEY.cose, ...fields });
    const check = (keys: readonly POIPublicKey[]): PriceStatement[] =>
        checkCheckpointPriceStatements(cp, [item], undefined, signer => (signer === 'DE*GEF' ? keys : []));
    const prefix = `The price statement ${item.digestHex()} of the checkpoint '${cp.id}' is invalid: `;

    expect(check([key({ usages: [KeyUsages.PriceStatements] })])).toEqual([item]);
    expect(check([key()])).toEqual([item]);
    expect(() => check([])).toThrow(
        `${prefix}The key '${CPO_PRICE_KEY.id}' of the price statement is no signing key of the charging station operator 'DE*GEF'!`,
    );
    expect(() => check([key({ notAfter: '2026-10-20T09:00:00.000Z' })])).toThrow(
        `${prefix}The signing key '${CPO_PRICE_KEY.id}' of the charging station operator 'DE*GEF' is not valid at ${start}, when the price statement was signed!`,
    );
    expect(() => check([key({ usages: [KeyUsages.StatusStatements] })])).toThrow(
        `${prefix}The signing key '${CPO_PRICE_KEY.id}' of the charging station operator 'DE*GEF' may not sign 'priceStatements', only 'statusStatements'!`,
    );
    // The signature is not part of the digest: another one leaves the tree as named.
    const forged = PriceStatement.parse({ ...item.json, value: price({ entityId: 'DE*GEF*E2*2' }).value });
    expect(forged.digestHex()).toBe(item.digestHex());
    expect(() => checkCheckpointPriceStatements(cp, [forged], undefined, () => [key()])).toThrow(
        `${prefix}The signature of the price statement is invalid: The signature is invalid!`,
    );
});

it('checks the signatures of the status statements of a checkpoint by the keys of their operators, in the words of WWCP_POI3', () => {
    const statusOf = (fields: Partial<Parameters<typeof makeStatementJSON>[1]> = {}): StatusStatement =>
        StatusStatement.parse(
            makeStatementJSON(CPO_STATUS_KEY, { status: 'available', signedAt: start, validFrom: start, sequence: 0, ...fields }),
        );
    const item = statusOf();
    const cp = signedCheckpoint(
        { statusStatements: { '@merkleRoot': toHex(statusStatementsRoot([item]).root), '@size': 1 } },
        RNO_ALPHA_SIGN,
        start,
    );
    const key = (fields: JSONObject = {}): POIPublicKey =>
        POIPublicKey.parse({ '@id': CPO_STATUS_KEY.id, key: CPO_STATUS_KEY.cose, ...fields });
    const check = (keys: readonly POIPublicKey[]): StatusStatement[] =>
        checkCheckpointStatusStatements(cp, [item], undefined, signer => (signer === 'DE*GEF' ? keys : []));
    const prefix = `The status statement ${item.digestHex()} of the checkpoint '${cp.id}' is invalid: `;

    expect(check([key({ usages: [KeyUsages.StatusStatements] })])).toEqual([item]);
    expect(check([key()])).toEqual([item]);
    expect(() => check([])).toThrow(
        `${prefix}The key '${CPO_STATUS_KEY.id}' of the status statement is no signing key of the charging station operator 'DE*GEF'!`,
    );
    expect(() => check([key({ notAfter: '2026-10-20T09:00:00.000Z' })])).toThrow(
        `${prefix}The signing key '${CPO_STATUS_KEY.id}' of the charging station operator 'DE*GEF' is not valid at ${start}, when the status statement was signed!`,
    );
    expect(() => check([key({ usages: [KeyUsages.PriceStatements] })])).toThrow(
        `${prefix}The signing key '${CPO_STATUS_KEY.id}' of the charging station operator 'DE*GEF' may not sign 'statusStatements', only 'priceStatements'!`,
    );

    // The signature is not part of the digest: another one leaves the tree as named.
    const forged = StatusStatement.parse({ ...item.json, value: statusOf({ status: 'charging' }).value });
    expect(forged.digestHex()).toBe(item.digestHex());
    expect(() => checkCheckpointStatusStatements(cp, [forged], undefined, () => [key()])).toThrow(
        `${prefix}The signature of the status statement is invalid: The signature is invalid!`,
    );

    // Signed after the checkpoint: in the words of WWCP_POI3, naming its digest.
    const late = statusOf({ signedAt: '2026-10-20T10:00:01.000Z', validFrom: '2026-10-20T10:00:01.000Z' });
    const lateCp = signedCheckpoint(
        { statusStatements: { '@merkleRoot': toHex(statusStatementsRoot([late]).root), '@size': 1 } },
        RNO_ALPHA_SIGN,
        start,
    );
    expect(() => {
        verifyCheckpointStatusStatements(lateCp, [late]);
    }).toThrow(`The status statement ${late.digestHex()} was signed after the checkpoint '${lateCp.id}' was made!`);

    // Signed with an algorithm of the epoch of the checkpoint (11.1), as price statements.
    verifyCheckpointStatusStatements(
        cp,
        [item],
        EpochProfiles.parse({ ...EpochProfiles.FIRST.toJSON(), signatureAlgorithms: ['Ed25519'] }),
    );
    expect(() => {
        verifyCheckpointStatusStatements(
            cp,
            [item],
            EpochProfiles.parse({ ...EpochProfiles.FIRST.toJSON(), signatureAlgorithms: ['ES256', 'ML-DSA-65'] }),
        );
    }).toThrow(
        `The signature algorithm 'Ed25519' of the status statement ${item.digestHex()} of the checkpoint '${cp.id}' is not one of the epoch 1, ES256, ML-DSA-65!`,
    );
    const later: Checkpoint = Object.assign(Object.create(Object.getPrototypeOf(cp) as object) as Checkpoint, cp, { epoch: 2 });
    expect(() => {
        verifyCheckpointStatusStatements(later, [item]);
    }).toThrow(`The profiles of the epoch 2 of the checkpoint '${cp.id}' are not known here!`);
});

it('checks the complete operational and administrative vocabulary separately for each entity type', () => {
    const common = [
        'available',
        'charging',
        'error',
        'inDeployment',
        'offline',
        'outOfService',
        'removed',
        'reserved',
        'unknown',
        'unspecified',
    ];
    const evseOnly = [
        'blocked',
        'doorNotClosed',
        'inoperative',
        'occupied',
        'outOfOrder',
        'pluggedIn',
        'unavailable',
        'waitingForPlugin',
    ];
    const larger = ['partialAvailable', 'planned'];
    const admin = ['inDeployment', 'internalUse', 'operational', 'outOfService', 'planned', 'unknown', 'unspecified'];
    for (const [entityType, entityId] of [
        ['EVSE', 'DE*GEF*E2*1'],
        ['ChargingStation', 'DE*GEF*S2'],
        ['ChargingPool', 'DE*GEF*P1'],
    ] as const) {
        const base = makeStatementJSON(CPO_STATUS_KEY, {
            entityType,
            entityId,
            status: 'available',
            sequence: 0,
            validFrom: start,
            signedAt: start,
        });
        const evse = entityType === 'EVSE';
        for (const status of [...common, ...(evse ? evseOnly : larger)])
            expect(StatusStatement.parse({ ...base, status }).status).toBe(status);
        for (const status of ['Available', 'operational', ...(evse ? larger : evseOnly)])
            expect(() => StatusStatement.parse({ ...base, status })).toThrow(/operational status/u);
        for (const adminStatus of [...admin, ...(evse ? ['blocked'] : [])])
            expect(StatusStatement.parse({ ...base, adminStatus }).adminStatus).toBe(adminStatus);
        for (const adminStatus of ['Operational', 'charging', ...(evse ? [] : ['blocked'])])
            expect(() => StatusStatement.parse({ ...base, adminStatus })).toThrow(/administrative status/u);
    }
});

it('allows reservation expiry at either endpoint and rejects out-of-window or noncanonical reservation data', () => {
    const base = makeStatementJSON(CPO_STATUS_KEY, {
        status: 'reserved',
        sequence: 0,
        signedAt: start,
        validFrom: start,
        validUntil: end,
    });
    const parse = (data: JSONObject): StatusStatement =>
        StatusStatement.parse({
            ...base,
            reservation: { reservationId: 'r1', ...data },
        });
    for (const expiresAt of [start, end]) expect(parse({ expiresAt }).reservation?.expiresAt).toBe(Date.parse(expiresAt));
    for (const expiresAt of ['2026-10-20T09:59:59.999Z', '2026-10-20T10:30:00.001Z'])
        expect(() => parse({ expiresAt })).toThrow(/expiresAt/u);
    expect(() => parse({ reservationId: ' r1' })).toThrow(/reservation/u);
    for (const eMobilityProviderId of ['DE*EMP', 'DEEMP', 'de-emp', ' DE-EMP'])
        expect(() => parse({ eMobilityProviderId })).toThrow(/eMobilityProviderId/u);
    expect(() => parse({ holderCommitment: 'A'.repeat(64) })).toThrow(/holderCommitment/u);
    expect(() => parse({ contractId: 'private' })).toThrow(/contractId/u);
});
