import { createHash, createPrivateKey, sign } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { asText, defined, readJSON } from './helpers.ts';
import { specification } from './conformance.ts';

import { without } from '../src/json/value.ts';

import {
    ATTESTATION_CONTEXT,
    CHECKPOINT_CONTEXT,
    CHECKPOINT_SIGNATURE_CONTEXT,
    Checkpoint,
    KeyUsages,
    POIClient,
    POIPublicKey,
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
    skeleton,
    statusStatementsRoot,
    toHex,
    verifyChargingStation,
    verifyCheckpointStatusStatements,
    verifyStatusAvailability,
    verifyStatusStatementChain,
    verifyStatusStatements,
    type JSONObject,
    type JSONValue,
} from '../src/index.ts';


const keyFromSpec = (prefix: string): { id: string, cose: string, seed: string } => {
    const vector = defined(specification.signatures.find(item => item.keyId.startsWith(prefix)), `Key ${prefix}`);
    return { id: vector.keyId, cose: vector.coseKey, seed: defined(vector.privateSeed, `Seed ${prefix}`) };
};

const CPO_STATUS_KEY = keyFromSpec('06c3b3e2');
const CPO_PRICE_KEY  = keyFromSpec('ea671729');
const RNO_ALPHA_ID   = keyFromSpec('1ef48003');
const RNO_ALPHA_SIGN = keyFromSpec('8cb46c0f');
const WITNESS_KEY    = keyFromSpec('a287cebc');

type SpecKey = ReturnType<typeof keyFromSpec>;

const signEd25519 = (seed: string, bytes: Uint8Array): string =>
    sign(null, bytes, createPrivateKey({
        key:    Buffer.concat([ Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(seed, 'hex') ]),
        format: 'der',
        type:   'pkcs8',
    })).toString('base64');

const sha256Hex = (text: string): string =>
    createHash('sha256').update(text, 'utf8').digest('hex');

function makeStatementJSON(signerKey: SpecKey,
                           fields: {
                               roamingNetworkId?: string;
                               entityType?:       string;
                               entityId?:         string;
                               status:            string;
                               adminStatus?:      string;
                               reservation?:      JSONObject;
                               validFrom:         string;
                               validUntil?:       string;
                               sequence:          number;
                               previous?:         string;
                               after?:            string;
                               signer?:           string;
                               signedAt:          string;
                           }): JSONObject {

    const unsigned: JSONObject = {
        '@context':       STATUS_STATEMENT_CONTEXT,
        roamingNetworkId: fields.roamingNetworkId ?? 'QA',
        entityType:       fields.entityType       ?? 'EVSE',
        entityId:         fields.entityId         ?? 'DE*GEF*E2*1',
        status:           fields.status,
        ...(fields.adminStatus !== undefined ? { adminStatus: fields.adminStatus } : {}),
        ...(fields.reservation !== undefined ? { reservation: fields.reservation } : {}),
        validFrom:        fields.validFrom,
        ...(fields.validUntil  !== undefined ? { validUntil:  fields.validUntil }  : {}),
        sequence:         fields.sequence,
        ...(fields.previous    !== undefined ? { previous:    fields.previous }    : {}),
        ...(fields.after       !== undefined ? { after:       fields.after }       : {}),
        role:             'chargingStationOperator',
        signer:           fields.signer ?? 'DE*GEF',
        signedAt:         fields.signedAt,
        algorithm:        'Ed25519',
        keyId:            signerKey.id,
    };

    return {
        ...unsigned,
        value: signEd25519(signerKey.seed, canonicalJSONBytes(unsigned)),
    };

}

function buildStationFixture(cpoStatusNotAfter?: string): {
    anchor:       TrustAnchor;
    proofJSON:    JSONObject;
    rnoSignKey:   SpecKey;
    witnessKey:   POIPublicKey;
} {

    const netJSON = clone(readJSON('published/QA.json') as JSONObject);
    delete netJSON['eTags'];

    const cpoList = netJSON['chargingStationOperators'] as JSONObject[];
    const gef     = defined(cpoList.find(op => op['@id'] === 'DE*GEF'));
    gef['signingKeys'] = [
        {
            '@id':    CPO_STATUS_KEY.id,
            key:      CPO_STATUS_KEY.cose,
            ...(cpoStatusNotAfter !== undefined ? { notAfter: cpoStatusNotAfter } : {}),
            usages:   [ KeyUsages.StatusStatements ],
        },
        {
            '@id':    CPO_PRICE_KEY.id,
            key:      CPO_PRICE_KEY.cose,
            usages:   [ KeyUsages.PriceStatements ],
        },
    ].sort((a, b) => asText(a['@id']) < asText(b['@id']) ? -1 : 1);

    const idKeyObj: JSONObject = { '@id': RNO_ALPHA_ID.id, key: RNO_ALPHA_ID.cose, holder: 'Alpha' };
    const ksContent: JSONObject = {
        '@context':                 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/keyStatement/v3',
        roamingNetworkId:           'QA',
        roamingNetworkOperatorId:   'OCC',
        identityKeys:               [ idKeyObj ],
        minConsensus:               1,
        signedAt:                   '2026-10-20T00:00:00.000Z',
        validUntil:                 '2026-11-20T00:00:00.000Z',
    };
    const ksSigInput: JSONObject = {
        ...ksContent,
        algorithm:  'Ed25519',
        keyId:      RNO_ALPHA_ID.id,
    };
    const keyStatement: JSONObject = {
        ...ksContent,
        signatures: [ {
            algorithm: 'Ed25519',
            keyId:     RNO_ALPHA_ID.id,
            value:     signEd25519(RNO_ALPHA_ID.seed, canonicalJSONBytes(ksSigInput)),
        } ],
    };

    const certUnsigned: JSONObject = {
        '@context':               SIGNING_KEY_CERTIFICATE_CONTEXT,
        roamingNetworkOperatorId: 'OCC',
        signingKey:               {
            '@id':    RNO_ALPHA_SIGN.id,
            key:      RNO_ALPHA_SIGN.cose,
            holder:   'Alpha',
        },
        signedAt:                 '2026-10-20T00:00:00.000Z',
        algorithm:                'Ed25519',
        keyId:                    RNO_ALPHA_ID.id,
    };
    const certSigned: JSONObject = {
        ...certUnsigned,
        value: signEd25519(RNO_ALPHA_ID.seed, canonicalJSONBytes(certUnsigned)),
    };

    netJSON['operator'] = {
        '@id':                    'OCC',
        name:                     { en: 'Open Charging Cloud' },
        keyStatement:             without(keyStatement, '@context'),
        signingKeyCertificates:   [ without(certSigned, '@context') ],
        identityKeys:             [ idKeyObj ],
        created:                  '2026-10-01T00:00:00.000Z',
        lastChange:               '2026-10-20T00:00:00.000Z',
    };

    const net       = RoamingNetwork.parse(netJSON);
    const eff       = net.effectiveContent;
    const rootSkel  = skeleton(eff, 'roamingNetwork', 'sha256');
    const operators = eff['chargingStationOperators'] as JSONObject[];
    const op0       = defined(operators[0]);
    const pools     = op0['chargingPools'] as JSONObject[];
    const p2Index   = pools.findIndex(p => (p['chargingStations'] as JSONObject[]).some(s => s['@id'] === 'DE*GEF*S2'));
    const p2        = defined(pools[p2Index]);
    const stations  = p2['chargingStations'] as JSONObject[];
    const s2Index   = stations.findIndex(s => s['@id'] === 'DE*GEF*S2');
    const s2        = defined(stations[s2Index]);

    const poolSkel  = skeleton(p2, 'chargingPool', 'sha256');
    poolSkel['chargingStations'] = {
        '@size':   stations.length,
        '@leaves': [ {
            '@index':     s2Index,
            '@auditPath': auditPath('sha256', stations.map(st => leafHash('sha256', canonicalJSONBytes(skeleton(st, 'chargingStation', 'sha256')))), s2Index)
                              .map(b => Buffer.from(b).toString('hex')),
            '@entity':    s2,
        } ],
    };

    const opSkel = skeleton(op0, 'chargingStationOperator', 'sha256');
    opSkel['chargingPools'] = {
        '@size':   pools.length,
        '@leaves': [ {
            '@index':     p2Index,
            '@auditPath': auditPath('sha256', pools.map(pl => leafHash('sha256', canonicalJSONBytes(skeleton(pl, 'chargingPool', 'sha256')))), p2Index)
                              .map(b => Buffer.from(b).toString('hex')),
            '@entity':    poolSkel,
        } ],
    };

    rootSkel['chargingStationOperators'] = {
        '@size':   operators.length,
        '@leaves': [ {
            '@index':     0,
            '@auditPath': auditPath('sha256', operators.map(o => leafHash('sha256', canonicalJSONBytes(skeleton(o, 'chargingStationOperator', 'sha256')))), 0)
                              .map(b => Buffer.from(b).toString('hex')),
            '@entity':    opSkel,
        } ],
    };

    const eTag     = net.effectiveTreeETag('sha256');
    const commitId = 'a'.repeat(64);
    const attUnsigned: JSONObject = {
        '@context':       ATTESTATION_CONTEXT,
        roamingNetworkId: 'QA',
        commitId,
        revision:         1,
        eTag:             etagToJSON(eTag),
        role:             'roamingNetworkOperator',
        signer:           'OCC',
        signedAt:         '2026-10-20T09:55:00.000Z',
        validUntil:       '2026-10-20T12:00:00.000Z',
        algorithm:        'Ed25519',
        keyId:            RNO_ALPHA_SIGN.id,
    };
    const attestation: JSONObject = {
        ...attUnsigned,
        value: signEd25519(RNO_ALPHA_SIGN.seed, canonicalJSONBytes(attUnsigned)),
    };

    const proofJSON: JSONObject = {
        '@context':       PROOF_CONTEXT,
        hashAlgorithm:    'sha256',
        commitId,
        revision:         1,
        roamingNetwork:   rootSkel,
        attestations:     [ attestation ],
    };

    const anchor = TrustAnchor.create(
        'QA',
        [ 'https://poi.example.org/RNs/QA' ],
        [ [ RNO_ALPHA_ID.id ] ],
        1
    );

    const witnessKey = POIPublicKey.parse({
        '@id': WITNESS_KEY.id,
        key:   WITNESS_KEY.cose,
    });

    return { anchor, proofJSON, rnoSignKey: RNO_ALPHA_SIGN, witnessKey };

}

function buildCheckpointWithStatusStatements(statements: readonly StatusStatement[],
                                             rnoSignKey: SpecKey,
                                             createdAt:  string,
                                             witnessSigner?: { name: string, key: SpecKey }): {
    checkpoint: Checkpoint;
    proofs:     StatusStatementProof[];
} {

    const ordered = [ ...statements ].sort((a, b) =>
        (a.entityType < b.entityType ? -1 : a.entityType > b.entityType ? 1 : 0) ||
        (a.entityId   < b.entityId   ? -1 : a.entityId   > b.entityId   ? 1 : 0) ||
        (a.sequence - b.sequence));

    const { root, size } = statusStatementsRoot(ordered, 'sha256');
    const commitLeaf     = leafHash('sha256', canonicalJSONBytes({ commitId: 'a'.repeat(64), eTags: [ [ 'effectiveTree', 'sha256', 'b'.repeat(64) ] ], revision: 1 }));
    const commitsMerkle  = toHex(merkleRootOfLeafHashes('sha256', [ commitLeaf ]));

    const content: JSONObject = {
        '@context':       CHECKPOINT_CONTEXT,
        roamingNetworkId: 'QA',
        epoch:            1,
        sequence:         0,
        commitId:         'a'.repeat(64),
        revision:         1,
        eTags:            [ [ 'effectiveTree', 'sha256', 'hex', 'b'.repeat(64) ] ],
        commits:          { '@merkleRoot': commitsMerkle, '@size': 1 },
        statusStatements: { '@merkleRoot': toHex(root),   '@size': size },
        createdAt,
    };

    const cpId = toHex(hash('sha256', canonicalJSONBytes(content)));
    const cpWithId: JSONObject = { '@id': cpId, ...content };

    const makeCpSig = (role: string, signer: string | undefined, key: SpecKey): JSONObject => {
        const sigFields: JSONObject = {
            '@context': CHECKPOINT_SIGNATURE_CONTEXT,
            algorithm:  'Ed25519',
            keyId:      key.id,
            role,
            signedAt:   createdAt,
            ...(signer !== undefined ? { signer } : {}),
            checkpoint: cpWithId,
        };
        return {
            role,
            ...(signer !== undefined ? { signer } : {}),
            signedAt:   createdAt,
            algorithm:  'Ed25519',
            keyId:      key.id,
            value:      signEd25519(key.seed, canonicalJSONBytes(sigFields)),
        };
    };

    const signatures: JSONObject[] = [ makeCpSig('roamingNetworkOperator', 'OCC', rnoSignKey) ];
    if (witnessSigner !== undefined)
        signatures.push(makeCpSig('witness', witnessSigner.name, witnessSigner.key));

    const checkpoint = Checkpoint.parse({ ...cpWithId, signatures });
    const leafHashes = ordered.map(s => leafHash('sha256', s.digest()));
    const proofs     = ordered.map((s, idx) => StatusStatementProof.parse({
        '@context':      STATUS_STATEMENT_PROOF_CONTEXT,
        checkpointId:    cpId,
        statusStatement: s.json,
        '@index':        idx,
        '@size':         ordered.length,
        '@auditPath':    auditPath('sha256', leafHashes, idx).map(b => toHex(b)),
    }));

    return { checkpoint, proofs };

}


describe('Operational status statements, reservation commitments and AFIR availability verification (12.6, 14.11)', () => {

    it('parses and verifies CPO-signed status statements and privacy-preserving reservations while refusing invalid shapes', () => {

        const commitment = sha256Hex('salt-01:DE-EMP-CONTRACT-99');
        const resJSON: JSONObject = {
            reservationId:       'RES-2026-0042',
            expiresAt:           '2026-10-20T10:30:00.000Z',
            eMobilityProviderId: 'DE-EMP',
            holderCommitment:    commitment,
        };

        const standalone = StatusReservation.parse({ '@context': STATUS_RESERVATION_CONTEXT, ...resJSON });
        expect(standalone.reservationId).toBe('RES-2026-0042');
        expect(standalone.holderCommitment).toBe(commitment);

        const s0JSON = makeStatementJSON(CPO_STATUS_KEY, {
            status:      'reserved',
            adminStatus: 'operational',
            reservation: resJSON,
            signedAt:    '2026-10-20T09:59:58.000Z',
            validFrom:   '2026-10-20T10:00:00.000Z',
            validUntil:  '2026-10-20T10:30:00.000Z',
            sequence:    0,
        });

        const s0 = StatusStatement.parse(s0JSON);
        expect(s0.status).toBe('reserved');
        expect(s0.isUsable).toBe(true);
        expect(s0.reservation?.eMobilityProviderId).toBe('DE-EMP');

        // Refuses reservation when status !== 'reserved'
        expect(() => StatusStatement.parse({ ...s0JSON, status: 'available' })).toThrow(/reserved/u);

        // Refuses embedded @context on reservation
        expect(() => StatusStatement.parse({
            ...s0JSON,
            reservation: { '@context': STATUS_RESERVATION_CONTEXT, ...resJSON },
        })).toThrow(/@context/u);

        // Refuses EVSE-only status on ChargingStation
        expect(() => StatusStatement.parse(makeStatementJSON(CPO_STATUS_KEY, {
            entityType: 'ChargingStation',
            entityId:   'DE*GEF*S2',
            status:     'doorNotClosed',
            signedAt:   '2026-10-20T10:00:00.000Z',
            validFrom:  '2026-10-20T10:00:00.000Z',
            sequence:   0,
        }))).toThrow(/Missing or invalid operational status of the \w+ status statement!/u);

        // Refuses key restricted to priceStatements
        const priceOnlyKey = POIPublicKey.parse({ '@id': CPO_STATUS_KEY.id, key: CPO_STATUS_KEY.cose, usages: [ KeyUsages.PriceStatements ] });
        expect(() => s0.verify('QA', 'DE*GEF', [ priceOnlyKey ])).toThrow(/statusStatements/u);

    });

    it('verifies point-in-time status, checkpoint inclusion proofs, AFIR availability windows, key expiry clamping and POIClient', async () => {

        const { anchor, proofJSON, rnoSignKey, witnessKey } = buildStationFixture('2026-10-20T10:55:00.000Z');
        const station = verifyChargingStation(anchor, proofJSON, {
            evseId: 'DE*GEF*E2*1',
            at:     '2026-10-20T10:30:00.000Z',
        });

        // Window [10:00, 11:00) (60m = 3,600,000 ms), CPO key expires at 10:55!
        // s0: [10:00, 10:20) available / operational        -> 20m UP
        // s1: [10:20, 10:35) reserved  / operational        -> 15m UP
        // s2: [10:35, 10:45) outOfOrder / operational       -> 10m DOWN (validUntil 10:45)
        // gap:[10:45, 10:50)                                ->  5m UNKNOWN
        // s3: [10:50, +inf)  charging  / operational, clamped at key.notAfter 10:55! -> 5m UP + [10:55, 11:00) 5m UNKNOWN!
        // Total: UP = 40m (2,400,000 ms = 6666 bps), DOWN = 10m (600,000 ms), UNKNOWN = 10m (600,000 ms).
        const s0 = StatusStatement.parse(makeStatementJSON(CPO_STATUS_KEY, {
            status:      'available',
            adminStatus: 'operational',
            signedAt:    '2026-10-20T10:00:00.000Z',
            validFrom:   '2026-10-20T10:00:00.000Z',
            sequence:    0,
        }));
        const s1 = StatusStatement.parse(makeStatementJSON(CPO_STATUS_KEY, {
            status:      'reserved',
            adminStatus: 'operational',
            reservation: { reservationId: 'RES-99', holderCommitment: sha256Hex('secret-token') },
            signedAt:    '2026-10-20T10:20:00.000Z',
            validFrom:   '2026-10-20T10:20:00.000Z',
            validUntil:  '2026-10-20T10:35:00.000Z',
            sequence:    1,
            previous:    s0.digestHex(),
        }));
        const s2 = StatusStatement.parse(makeStatementJSON(CPO_STATUS_KEY, {
            status:      'outOfOrder',
            adminStatus: 'operational',
            signedAt:    '2026-10-20T10:35:00.000Z',
            validFrom:   '2026-10-20T10:35:00.000Z',
            validUntil:  '2026-10-20T10:45:00.000Z',
            sequence:    2,
            previous:    s1.digestHex(),
        }));
        const s3 = StatusStatement.parse(makeStatementJSON(CPO_STATUS_KEY, {
            status:      'charging',
            adminStatus: 'operational',
            signedAt:    '2026-10-20T10:50:00.000Z',
            validFrom:   '2026-10-20T10:50:00.000Z',
            sequence:    3,
            previous:    s2.digestHex(),
        }));

        verifyStatusStatementChain([ s0, s1, s2, s3 ]);

        const { checkpoint, proofs } = buildCheckpointWithStatusStatements(
            [ s0, s1, s2, s3 ],
            rnoSignKey,
            '2026-10-20T10:52:00.000Z',
            { name: 'witness-de-1', key: WITNESS_KEY }
        );
        verifyCheckpointStatusStatements(checkpoint, [ s3, s1, s0, s2 ]);
        for (const p of proofs)
            p.verify(checkpoint);

        // Point-in-time at 10:25 -> reserved (s1)
        const at25 = verifyStatusStatements(station, [ s0, s1, s2, s3 ], { at: '2026-10-20T10:25:00.000Z' });
        expect(at25.get('EVSE:DE*GEF*E2*1')?.statement.status).toBe('reserved');
        expect(at25.get('EVSE:DE*GEF*E2*1')?.statement.reservation?.reservationId).toBe('RES-99');

        // Point-in-time at 10:57 (after signing key expired at 10:55!) -> inactive!
        const at57 = verifyStatusStatements(station, [ s0, s1, s2, s3 ], { at: '2026-10-20T10:57:00.000Z' });
        expect(at57.has('EVSE:DE*GEF*E2*1')).toBe(false);

        // Windowed AFIR audit with checkpoint + witness quorum
        const audit = verifyStatusAvailability({
            station,
            entityType:  'EVSE',
            entityId:    'DE*GEF*E2*1',
            windowStart: '2026-10-20T10:00:00.000Z',
            windowEnd:   '2026-10-20T11:00:00.000Z',
            statements:  [ s0, s1, s2, s3 ],
            checkpoints: [ checkpoint ],
            proofs,
            policy: {
                minimumAvailabilityBasisPoints: 6600,
                requireCheckpoints:             true,
                witnesses:                      [ { witness: 'witness-de-1', key: witnessKey } ],
                requiredWitnesses:              1,
            },
        });

        expect(audit.totalMs).toBe(3_600_000);
        expect(audit.upMs).toBe(2_400_000);
        expect(audit.downMs).toBe(600_000);
        expect(audit.unknownMs).toBe(600_000);
        expect(audit.availabilityBasisPoints).toBe(6666);
        expect(audit.meetsTarget).toBe(true);
        expect(audit.witnessedBy).toEqual([ 'witness-de-1' ]);
        expect(audit.timeline).toHaveLength(6);

        // Sequence gap is refused!
        expect(() => verifyStatusAvailability({
            station,
            entityType:  'EVSE',
            entityId:    'DE*GEF*E2*1',
            windowStart: '2026-10-20T10:00:00.000Z',
            windowEnd:   '2026-10-20T11:00:00.000Z',
            statements:  [ s0, s1, s3 ],
        })).toThrow(/follow/u);

        // POIClient.statusStatements end-to-end
        const client = new POIClient(anchor, {
            fetch: async (url: string): Promise<{ ok: boolean, status: number, text(): Promise<string> }> => {
                await Promise.resolve();
                let payload: JSONValue;
                if (url.endsWith('/EVSEs/DE*GEF*E2*1/proof'))
                    payload = proofJSON;
                else if (url.endsWith('/EVSEs/DE*GEF*E2*1/statusStatements'))
                    payload = parseJSON(canonicalJSON({ statusStatements: [ s0.json, s1.json ] }));
                else
                    return { ok: false, status: 404, text: async (): Promise<string> => Promise.resolve('not found') };

                return {
                    ok:     true,
                    status: 200,
                    text:   async (): Promise<string> => Promise.resolve(canonicalJSON(payload)),
                };
            },
        });

        const checked = await client.statusStatements({ evseId: 'DE*GEF*E2*1' }, { at: '2026-10-20T10:25:00.000Z' });
        expect(checked.statuses.get('EVSE:DE*GEF*E2*1')?.statement.status).toBe('reserved');

    });

});
