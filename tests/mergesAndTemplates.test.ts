/*
 * Copyright (c) 2014-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of WWCP POI TS <https://github.com/OpenChargingCloud/WWCP_POI.TS>
 *
 * Licensed under the Affero GPL license, Version 3.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.gnu.org/licenses/agpl.html
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import { generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';
import { CoseCurves, CoseKey } from '@vanaheimr/cose';

import {
    CHANGE_SET_CONTEXT,
    COMMIT_CONTEXT,
    CONFLICT_MARKER_PROPERTY,
    ChangeSet,
    Commit,
    Decimal,
    History,
    KEY_STATEMENT_CONTEXT,
    MAX_TRUST_LIST_SIZE,
    MeasurementKeyError,
    POIError,
    ROAMING_NETWORK_CONTEXT,
    RoamingNetwork,
    SIGNING_KEY_CERTIFICATE_CONTEXT,
    TRUST_LIST_CONTEXT,
    TrustAnchor,
    TrustList,
    applyChangeSet,
    canonicalJSON,
    canonicalJSONBytes,
    changeSetIdentification,
    clone,
    etagToJSON,
    hash,
    mergeChangeSetId,
    parseJSON,
    parseMeasurementPublicKey,
    selectCanonicalHead,
    toBase64,
    toHex,
    tryMergeCommits,
    tryMergeVersions,
    verifyCheckpointEvidenceRecord,
    type JSONObject,
} from '../src/index.ts';
import { buildCheckpointEvidenceContent } from '../src/verifier/checkpointEvidenceRecord.ts';
import { without } from '../src/json/value.ts';

const here = dirname(fileURLToPath(import.meta.url));
const published = (name: string): JSONObject =>
    parseJSON(readFileSync(resolve(here, 'vectors/csharp-9634070/published', name), 'utf8')) as JSONObject;

function makeEd25519(
    id: string,
    holder?: string,
    usages?: readonly string[],
): {
    readonly keyId: string;
    readonly pubJSON: JSONObject;
    readonly signBytes: (bytes: Uint8Array) => string;
} {
    const seed = new Uint8Array(hash('sha256', new TextEncoder().encode(id)));
    const cose = CoseKey.fromOkpPrivateKey(CoseCurves.Ed25519, seed);
    const pub = cose.publicKey();
    const pkcs8Prefix = Buffer.from('302e020100300506032b657004220420', 'hex');
    const privObj = {
        key: Buffer.concat([pkcs8Prefix, Buffer.from(seed)]),
        format: 'der' as const,
        type: 'pkcs8' as const,
    };
    const keyId = toHex(pub.thumbprint('sha256'));
    const keyBytes = toBase64(pub.toBytes());
    const pubJSON: JSONObject = {
        '@id': keyId,
        key: keyBytes,
        ...(holder === undefined ? {} : { holder }),
        ...(usages === undefined ? {} : { usages: [...usages].sort() }),
    };
    return {
        keyId,
        pubJSON,
        signBytes: (bytes: Uint8Array): string => sign(null, bytes, privObj).toString('base64'),
    };
}

function buildTestNetwork(): {
    readonly network: RoamingNetwork;
    readonly genesis: Commit;
    readonly rnoSign: ReturnType<typeof makeEd25519>;
    readonly rnoId: ReturnType<typeof makeEd25519>;
    readonly gefSign: ReturnType<typeof makeEd25519>;
    readonly gefId: ReturnType<typeof makeEd25519>;
    readonly exaSign: ReturnType<typeof makeEd25519>;
    readonly exaId: ReturnType<typeof makeEd25519>;
} {
    const rnoId = makeEd25519('rno-id-1', 'Alpha');
    const rnoSign = makeEd25519('rno-sig-1', 'Alpha', ['party']);
    const gefId = makeEd25519('gef-id-1');
    const gefSign = makeEd25519('gef-sig-1', undefined, ['party', 'infrastructure', 'tariffs']);
    const exaId = makeEd25519('exa-id-1');
    const exaSign = makeEd25519('exa-sig-1', undefined, ['party', 'infrastructure', 'tariffs']);

    const keyStatementUnsigned: JSONObject = {
        '@context': KEY_STATEMENT_CONTEXT,
        roamingNetworkId: 'rn1',
        roamingNetworkOperatorId: 'DE*RNO',
        identityKeys: [rnoId.pubJSON],
        minConsensus: 1,
        signedAt: '2026-01-01T00:00:00.000Z',
        validUntil: '2027-01-01T00:00:00.000Z',
    };
    const ksSigInput: JSONObject = {
        ...keyStatementUnsigned,
        algorithm: 'Ed25519',
        keyId: rnoId.keyId,
    };
    const keyStatement: JSONObject = {
        roamingNetworkId: 'rn1',
        roamingNetworkOperatorId: 'DE*RNO',
        identityKeys: [rnoId.pubJSON],
        minConsensus: 1,
        signedAt: '2026-01-01T00:00:00.000Z',
        validUntil: '2027-01-01T00:00:00.000Z',
        signatures: [
            {
                algorithm: 'Ed25519',
                keyId: rnoId.keyId,
                value: rnoId.signBytes(canonicalJSONBytes(ksSigInput)),
            },
        ],
    };

    const certUnsigned: JSONObject = {
        '@context': SIGNING_KEY_CERTIFICATE_CONTEXT,
        roamingNetworkOperatorId: 'DE*RNO',
        signingKey: rnoSign.pubJSON,
        signedAt: '2026-01-01T00:00:00.000Z',
        algorithm: 'Ed25519',
        keyId: rnoId.keyId,
    };
    const signingKeyCertificate: JSONObject = {
        roamingNetworkOperatorId: 'DE*RNO',
        signingKey: rnoSign.pubJSON,
        signedAt: '2026-01-01T00:00:00.000Z',
        algorithm: 'Ed25519',
        keyId: rnoId.keyId,
        value: rnoId.signBytes(canonicalJSONBytes(certUnsigned)),
    };

    const content: JSONObject = {
        '@context': ROAMING_NETWORK_CONTEXT,
        '@id': 'rn1',
        dataSource: 'v1',
        created: '2026-01-01T00:00:00.000Z',
        lastChange: '2026-01-01T00:00:00.000Z',
        operator: {
            '@id': 'DE*RNO',
            name: { en: 'RNO' },
            created: '2026-01-01T00:00:00.000Z',
            lastChange: '2026-01-01T00:00:00.000Z',
            identityKeys: [rnoId.pubJSON],
            keyStatement,
            signingKeyCertificates: [signingKeyCertificate],
        },
        chargingStationOperators: [
            {
                '@id': 'DE*EXA',
                name: { en: 'EXA' },
                created: '2026-01-01T00:00:00.000Z',
                lastChange: '2026-01-01T00:00:00.000Z',
                signingKeys: [exaSign.pubJSON],
                identityKeys: [exaId.pubJSON],
            },
            {
                '@id': 'DE*GEF',
                name: { en: 'GEF' },
                created: '2026-01-01T00:00:00.000Z',
                lastChange: '2026-01-01T00:00:00.000Z',
                signingKeys: [gefSign.pubJSON],
                identityKeys: [gefId.pubJSON],
                chargingPools: [
                    {
                        '@id': 'DE*GEF*P1',
                        created: '2026-01-01T00:00:00.000Z',
                        lastChange: '2026-01-01T00:00:00.000Z',
                        chargingStations: [
                            {
                                '@id': 'DE*GEF*S1',
                                created: '2026-01-01T00:00:00.000Z',
                                lastChange: '2026-01-01T00:00:00.000Z',
                                EVSEs: [
                                    {
                                        '@id': 'DE*GEF*E1*1',
                                        maxPower: 22000,
                                        created: '2026-01-01T00:00:00.000Z',
                                        lastChange: '2026-01-01T00:00:00.000Z',
                                    },
                                    {
                                        '@id': 'DE*GEF*E1*2',
                                        maxPower: 22000,
                                        created: '2026-01-01T00:00:00.000Z',
                                        lastChange: '2026-01-01T00:00:00.000Z',
                                    },
                                ],
                            },
                        ],
                    },
                ],
                EVSEGroups: [
                    {
                        '@id': 'DE*GEF*EG1',
                        EVSEIds: ['DE*GEF*E1*1'],
                        created: '2026-01-01T00:00:00.000Z',
                        lastChange: '2026-01-01T00:00:00.000Z',
                    },
                ],
            },
        ],
    };

    const network = RoamingNetwork.parse(content);
    const genesisBody: JSONObject = {
        '@context': COMMIT_CONTEXT,
        roamingNetworkId: 'rn1',
        revision: 0,
        eTags: network.eTags().map(eTag => etagToJSON(eTag, 'hex')),
    };
    const genesis = Commit.parse({
        '@id': toHex(hash('sha256', canonicalJSONBytes(genesisBody))),
        ...genesisBody,
    });

    return { network, genesis, rnoSign, rnoId, gefSign, gefId, exaSign, exaId };
}

function makeSignedCommit(
    parent: { readonly commit: Commit; readonly network: RoamingNetwork },
    changes: readonly JSONObject[],
    createdAt: string,
    signers: readonly ReturnType<typeof makeEd25519>[],
    options: { readonly preconditions?: readonly JSONObject[] } = {},
): { readonly commit: Commit; readonly network: RoamingNetwork; readonly changeSet: ChangeSet } {
    const beforeETags = parent.network
        .eTags()
        .filter(e => e.format !== 'effectiveTree')
        .map(e => etagToJSON(e, 'hex'));

    const probeJSON: JSONObject = {
        '@context': CHANGE_SET_CONTEXT,
        '@id': 'merge-00000000000000000000000000000000',
        roamingNetworkId: parent.network.id,
        createdAt,
        changes: [...changes],
        ...(options.preconditions === undefined ? {} : { preconditions: [...options.preconditions] }),
        beforeETags,
        afterETags: beforeETags,
    };

    const extractETags = (): ReturnType<typeof etagToJSON>[] => {
        let jsonTag = beforeETags[0] ?? null;
        let cborTag = beforeETags[1] ?? null;
        for (let step = 0; step < 3; step++) {
            try {
                const candidate = applyChangeSet(
                    parent.network,
                    ChangeSet.parse({ ...probeJSON, afterETags: [jsonTag, cborTag] }),
                    { checkOwnership: false },
                );
                return candidate
                    .eTags()
                    .filter(e => e.format !== 'effectiveTree')
                    .map(e => etagToJSON(e, 'hex'));
            } catch (e) {
                const m = e instanceof Error ? e.message : String(e);
                const match = /is (json|cbor):(sha256):hex:([0-9a-f]{64})/.exec(m);
                if (match?.[1] === undefined || match[2] === undefined || match[3] === undefined) throw e;
                const tuple = [match[1], match[2], 'hex', match[3]];
                if (match[1] === 'json') jsonTag = tuple;
                else cborTag = tuple;
            }
        }
        return [jsonTag, cborTag];
    };

    const afterETags = extractETags();
    const unsignedCS: JSONObject = {
        '@context': CHANGE_SET_CONTEXT,
        roamingNetworkId: parent.network.id,
        createdAt,
        changes: [...changes],
        ...(options.preconditions === undefined ? {} : { preconditions: [...options.preconditions] }),
        beforeETags,
        afterETags,
    };
    const csId = changeSetIdentification(unsignedCS);
    const fullCS: JSONObject = { '@id': csId, ...unsignedCS };
    const parsedUnsigned = ChangeSet.parse(fullCS);
    const signatures = signers.map(signer => ({
        algorithm: 'Ed25519',
        keyId: signer.keyId,
        value: signer.signBytes(parsedUnsigned.signingBytes({ algorithm: 'Ed25519', keyId: signer.keyId, value: '' })),
    }));
    const signedCS = ChangeSet.parse({ ...fullCS, signatures });
    const nextNetwork = applyChangeSet(parent.network, signedCS);

    const embeddedCS: JSONObject = { ...signedCS.json };
    delete embeddedCS['@context'];

    const commitUnsigned: JSONObject = {
        '@context': COMMIT_CONTEXT,
        roamingNetworkId: parent.network.id,
        revision: parent.commit.revision + 1,
        eTags: nextNetwork.eTags().map(e => etagToJSON(e, 'hex')),
        parentIds: [parent.commit.id],
        changeSet: clone(embeddedCS),
    };
    delete (commitUnsigned['changeSet'] as JSONObject)['signatures'];
    const commitId = toHex(hash('sha256', canonicalJSONBytes(commitUnsigned)));
    const commit = Commit.parse({
        '@id': commitId,
        ...commitUnsigned,
        changeSet: embeddedCS,
    });

    return { commit, network: nextNetwork, changeSet: signedCS };
}

describe('Effective templates for ParkingSpace and GridConnectionPoint.energyMeter (9.2)', () => {
    it('calculates effective ParkingSpace properties, unions, and lastChange from parkingSpaceTemplates', () => {
        const { network: base } = buildTestNetwork();
        const parkingId = makeEd25519('park-id-1');
        const parkingSign = makeEd25519('park-sig-1', undefined, ['party', 'infrastructure']);

        const content = clone(base.content);
        content['parkingOperators'] = [
            {
                '@id': 'DE*PRK',
                created: '2026-01-01T00:00:00.000Z',
                lastChange: '2026-01-05T00:00:00.000Z',
                signingKeys: [parkingSign.pubJSON],
                identityKeys: [parkingId.pubJSON],
                parkingProducts: [{ '@id': 'PROD-A' }, { '@id': 'PROD-B' }],
                parkingSpaceTemplates: [
                    {
                        '@id': 'TPL-1',
                        roofed: true,
                        illuminated: false,
                        maxVehicleHeight: Decimal.parse('2.1'),
                        parkingProductIds: ['PROD-B'],
                        parkingRestrictions: ['Customers', 'EVOnly'],
                        images: [{ url: 'https://example.org/tpl1.png', category: 'LOCATION', type: 'image/png' }],
                        created: '2026-01-01T00:00:00.000Z',
                        lastChange: '2026-01-04T00:00:00.000Z',
                    },
                    {
                        '@id': 'TPL-2',
                        roofed: false,
                        refrigerationOutlet: true,
                        parkingRestrictions: ['Handicapped', 'evonly'],
                        images: [
                            { url: 'https://example.org/tpl1.png', category: 'LOCATION', type: 'image/png' },
                            { url: 'https://example.org/tpl2.png', category: 'LOCATION', type: 'image/png' },
                        ],
                        created: '2026-01-01T00:00:00.000Z',
                        lastChange: '2026-01-06T00:00:00.000Z',
                    },
                ],
                parkingSpaces: [
                    {
                        '@id': 'PS-1',
                        illuminated: true,
                        parkingProductIds: ['PROD-A'],
                        parkingRestrictions: ['VIP'],
                        templateIds: ['tpl-1', 'TPL-2'],
                        created: '2026-01-01T00:00:00.000Z',
                        lastChange: '2026-01-02T00:00:00.000Z',
                    },
                ],
            },
        ];

        const parsed = RoamingNetwork.parse(content);
        const effective = parsed.effectiveContent;
        const space = ((effective['parkingOperators'] as JSONObject[])[0]?.['parkingSpaces'] as JSONObject[])[0] as JSONObject;

        // Own single wins (`illuminated: true`), otherwise first template giving one (`roofed: true` from TPL-1, `refrigerationOutlet: true` from TPL-2)
        expect(space['illuminated']).toBe(true);
        expect(space['roofed']).toBe(true);
        expect(space['refrigerationOutlet']).toBe(true);
        expect(canonicalJSON(space['maxVehicleHeight'] ?? null)).toBe('2.1');

        // Unions: case-insensitive deduplication on parkingRestrictions ('EVOnly' beats 'evonly'), ordinal sort
        expect(space['parkingProductIds']).toEqual(['PROD-A', 'PROD-B']);
        expect(space['parkingRestrictions']).toEqual(['Customers', 'EVOnly', 'Handicapped', 'VIP']);
        expect(space['images']).toEqual([
            { url: 'https://example.org/tpl1.png', category: 'LOCATION', type: 'image/png' },
            { url: 'https://example.org/tpl2.png', category: 'LOCATION', type: 'image/png' },
        ]);

        // Effective lastChange is latest of space and its templates (TPL-2 at 2026-01-06)
        expect(space['lastChange']).toBe('2026-01-06T00:00:00.000Z');
        expect(parsed.effectiveTreeETag('sha256').format).toBe('effectiveTree');
    });

    it('calculates effective GridConnectionPoint.energyMeter without adding lastChange to GridConnectionPoint', () => {
        const { network: base } = buildTestNetwork();
        const content = clone(base.content);
        content['energyMeterManufacturers'] = [
            {
                '@id': 'EMH',
                name: { en: 'EMH metering' },
                created: '2026-01-01T00:00:00.000Z',
                lastChange: '2026-01-01T00:00:00.000Z',
                signingKeys: [makeEd25519('emh-sig-1', undefined, ['party', 'models']).pubJSON],
                identityKeys: [makeEd25519('emh-id-1').pubJSON],
                energyMeterModels: [
                    {
                        '@id': 'ED300L',
                        hardwareRevisions: ['1.0'],
                        firmwareVersions: ['2.4'],
                        signatureMethods: ['EDL40', 'OCMF'],
                    },
                ],
            },
        ];
        content['gridOperators'] = [
            {
                '@id': 'DE*GRD',
                created: '2026-01-01T00:00:00.000Z',
                lastChange: '2026-01-02T00:00:00.000Z',
                energyMeterTemplates: [
                    {
                        '@id': 'EMT-1',
                        role: 'gridConnectionPoint',
                        manufacturerId: 'EMH',
                        modelId: 'ED300L',
                        hardwareRevision: '1.0',
                        firmwareVersion: '2.4',
                        signatureMethods: ['OCMF'],
                        created: '2026-01-01T00:00:00.000Z',
                        lastChange: '2026-01-08T00:00:00.000Z',
                    },
                ],
                gridConnectionPoints: [
                    {
                        '@id': 'GCP-1',
                        energyMeter: {
                            '@id': 'EM-GCP-1',
                            serialNumber: 'SN-9001',
                            signatureMethods: ['EDL40'],
                            templateIds: ['emt-1'],
                            created: '2026-01-01T00:00:00.000Z',
                            lastChange: '2026-01-03T00:00:00.000Z',
                        },
                    },
                ],
            },
        ];

        const parsed = RoamingNetwork.parse(content);
        const effective = parsed.effectiveContent;
        const point = (
            (effective['gridOperators'] as JSONObject[])[0]?.['gridConnectionPoints'] as JSONObject[]
        )[0] as JSONObject;
        const meter = point['energyMeter'] as JSONObject;

        expect(point['lastChange']).toBeUndefined();
        expect(meter['role']).toBe('gridConnectionPoint');
        expect(meter['manufacturerId']).toBe('EMH');
        expect(meter['modelId']).toBe('ED300L');
        expect(meter['signatureMethods']).toEqual(['EDL40', 'OCMF']);
        expect(meter['lastChange']).toBe('2026-01-08T00:00:00.000Z');
    });
});

describe('Deterministic three-way merges (5.3)', () => {
    it('merges concurrent branches deterministically to the same commit regardless of arrival order', () => {
        const { network, genesis, gefSign, exaSign, rnoSign } = buildTestNetwork();
        const root = { commit: genesis, network };

        const branchA = makeSignedCommit(
            root,
            [
                {
                    kind: 'UpdateProperty',
                    entityType: 'EVSE',
                    entityId: 'DE*GEF*E1*1',
                    propertyName: 'maxPower',
                    oldValue: 22000,
                    newValue: 11000,
                },
            ],
            '2026-02-01T00:01:00.000Z',
            [gefSign],
        );
        const branchB1 = makeSignedCommit(
            root,
            [
                {
                    kind: 'UpdateProperty',
                    entityType: 'ChargingStationOperator',
                    entityId: 'DE*EXA',
                    propertyName: 'telephone',
                    oldValue: null,
                    newValue: '+49 30 1',
                },
            ],
            '2026-02-01T00:02:00.000Z',
            [exaSign],
        );
        const branchB2 = makeSignedCommit(
            branchB1,
            [
                {
                    kind: 'UpdateProperty',
                    entityType: 'RoamingNetwork',
                    entityId: 'rn1',
                    propertyName: 'dataSource',
                    oldValue: 'v1',
                    newValue: 'v2',
                },
            ],
            '2026-02-01T00:03:00.000Z',
            [rnoSign],
        );

        const server1 = History.fromSnapshot({ commit: genesis.json, roamingNetwork: network.content }, { unanchored: true });
        server1.append(branchA.commit);
        server1.appendAll([branchB1.commit, branchB2.commit]);

        const server2 = History.fromSnapshot({ commit: genesis.json, roamingNetwork: network.content }, { unanchored: true });
        server2.appendAll([branchB1.commit, branchB2.commit]);
        server2.append(branchA.commit);

        expect(server1.tips).toHaveLength(1);
        expect(server2.tips).toHaveLength(1);
        expect(server1.head.commit.isMerge).toBe(true);
        expect(server1.head.commit.id).toBe(server2.head.commit.id);
        expect(server1.head.commit.revision).toBe(3);
        expect(server1.head.commit.parentIds).toEqual([branchB2.commit.id, branchA.commit.id]);
        expect(server1.head.network.content['dataSource']).toBe('v2');

        // Also verify selectCanonicalHead accepts the explicit merge commit and rejects a forged one:
        const mergeCommit = server1.head.commit;
        const selected = selectCanonicalHead({
            root: { commit: genesis.json, roamingNetwork: network.content },
            commits: [branchA.commit.json, branchB1.commit.json, branchB2.commit.json, mergeCommit.json],
        });
        expect(selected.headCommitId).toBe(mergeCommit.id);

        // Forging the merge changeSet (even with recomputed commit @id) is refused by both History and selectCanonicalHead:
        const forgedMerge = clone(mergeCommit.json);
        ((forgedMerge['changeSet'] as JSONObject)['changes'] as JSONObject[])[0] = {
            ...(((forgedMerge['changeSet'] as JSONObject)['changes'] as JSONObject[])[0] as JSONObject),
            oldValue: 99999,
        };
        delete forgedMerge['@id'];
        const forgedId = toHex(hash('sha256', canonicalJSONBytes(forgedMerge)));
        const forgedCommit = Commit.parse({ '@id': forgedId, ...forgedMerge });

        expect(() =>
            selectCanonicalHead({
                root: { commit: genesis.json, roamingNetwork: network.content },
                commits: [branchA.commit.json, branchB1.commit.json, branchB2.commit.json, forgedCommit.json],
            }),
        ).toThrow(/not the merge of its parents|can not be applied/);
    });

    it('merges arrays of identified elements element-by-element', () => {
        const base = buildTestNetwork();
        const { gefSign } = base;
        const left = makeSignedCommit(
            { commit: base.genesis, network: base.network },
            [
                {
                    kind: 'AddElement',
                    entityType: 'EVSEGroup',
                    entityId: 'DE*GEF*EG1',
                    elementPath: [{ propertyName: 'EVSEIds', elementId: 'DE*GEF*E1*2' }],
                    newValue: 'DE*GEF*E1*2',
                },
            ],
            '2026-02-01T00:01:00.000Z',
            [gefSign],
        );
        const right = makeSignedCommit(
            { commit: base.genesis, network: base.network },
            [
                {
                    kind: 'UpdateProperty',
                    entityType: 'EVSEGroup',
                    entityId: 'DE*GEF*EG1',
                    propertyName: 'description',
                    oldValue: null,
                    newValue: { en: 'Main group' },
                },
            ],
            '2026-02-01T00:02:00.000Z',
            [gefSign],
        );

        const merged = tryMergeVersions(
            base.network,
            left.network,
            right.network,
            mergeChangeSetId(left.commit.id, right.commit.id),
        );
        expect(merged.status).toBe('merged');
        if (merged.status === 'merged') {
            const gef = (merged.network.content['chargingStationOperators'] as JSONObject[])[1] as JSONObject;
            const grp = (gef['EVSEGroups'] as JSONObject[])[0] as JSONObject;
            expect(grp['EVSEIds']).toEqual(['DE*GEF*E1*1', 'DE*GEF*E1*2']);
            expect(grp['description']).toEqual({ en: 'Main group' });
        }
    });

    it('detects Precondition, RevokedKey, and criss-cross virtual merge base @conflict markers', () => {
        const base = buildTestNetwork();
        const root = { commit: base.genesis, network: base.network };

        // 1. Precondition conflict: branch A updates EVSE guarded by pool ETag, branch B updates pool hotline
        const gefOp = (base.network.content['chargingStationOperators'] as JSONObject[])[1] as JSONObject;
        const pool = (gefOp['chargingPools'] as JSONObject[])[0] as JSONObject;
        const poolETag = ['json', 'sha256', 'hex', toHex(hash('sha256', canonicalJSONBytes(pool)))];

        const guarded = makeSignedCommit(
            root,
            [
                {
                    kind: 'UpdateProperty',
                    entityType: 'EVSE',
                    entityId: 'DE*GEF*E1*1',
                    propertyName: 'maxPower',
                    oldValue: 22000,
                    newValue: 11000,
                },
            ],
            '2026-02-01T00:02:00.000Z',
            [base.gefSign],
            { preconditions: [{ entityType: 'ChargingPool', entityId: 'DE*GEF*P1', eTag: poolETag }] },
        );
        const poolChanged = makeSignedCommit(
            root,
            [
                {
                    kind: 'UpdateProperty',
                    entityType: 'ChargingPool',
                    entityId: 'DE*GEF*P1',
                    propertyName: 'hotline',
                    oldValue: null,
                    newValue: '+49 800 1234',
                },
            ],
            '2026-02-01T00:01:00.000Z',
            [base.gefSign],
        );

        const precCommits = new Map([
            [base.genesis.id, base.genesis],
            [guarded.commit.id, guarded.commit],
            [poolChanged.commit.id, poolChanged.commit],
        ]);
        const precVersions = new Map([
            [base.genesis.id, base.network],
            [guarded.commit.id, guarded.network],
            [poolChanged.commit.id, poolChanged.network],
        ]);
        const precResult = tryMergeCommits(precCommits, precVersions, guarded.commit, poolChanged.commit);
        expect(precResult.status).toBe('conflict');
        if (precResult.status === 'conflict') expect(precResult.conflicts[0]?.kind).toBe('Precondition');

        // 2. RevokedKey conflict: branch 1 rotates GEF's signing key, branch 2 signs with the replaced signing key
        const nextGefSign = makeEd25519('gef-sig-2', undefined, ['party', 'infrastructure', 'tariffs']);
        const keyRotated = makeSignedCommit(
            root,
            [
                {
                    kind: 'UpdateProperty',
                    entityType: 'ChargingStationOperator',
                    entityId: 'DE*GEF',
                    propertyName: 'signingKeys',
                    oldValue: [base.gefSign.pubJSON],
                    newValue: [nextGefSign.pubJSON],
                },
            ],
            '2026-02-01T00:01:00.000Z',
            [base.gefId],
        );

        const revCommits = new Map([
            [base.genesis.id, base.genesis],
            [guarded.commit.id, guarded.commit],
            [keyRotated.commit.id, keyRotated.commit],
        ]);
        const revVersions = new Map([
            [base.genesis.id, base.network],
            [guarded.commit.id, guarded.network],
            [keyRotated.commit.id, keyRotated.network],
        ]);
        // Clear preconditions test by making a plain commit signed with old gefSign:
        const signedWithOldKey = makeSignedCommit(
            root,
            [
                {
                    kind: 'UpdateProperty',
                    entityType: 'EVSE',
                    entityId: 'DE*GEF*E1*1',
                    propertyName: 'maxPower',
                    oldValue: 22000,
                    newValue: 11000,
                },
            ],
            '2026-02-01T00:02:00.000Z',
            [base.gefSign],
        );
        revCommits.set(signedWithOldKey.commit.id, signedWithOldKey.commit);
        revVersions.set(signedWithOldKey.commit.id, signedWithOldKey.network);

        const revResult = tryMergeCommits(revCommits, revVersions, signedWithOldKey.commit, keyRotated.commit);
        expect(revResult.status).toBe('conflict');
        if (revResult.status === 'conflict') {
            expect(revResult.conflicts[0]?.kind).toBe('RevokedKey');
            expect(revResult.conflicts[0]?.description).toContain('no longer names');
        }

        // 3. Criss-cross virtual merge base: x sets 11000, y sets 7400; server1 resolves on x -> 7400 (merges with y),
        // server2 resolves on y -> 11000 (merges with x). Merging the two criss-cross merges conflicts with @conflict marker!
        const x = signedWithOldKey;
        const y = makeSignedCommit(
            root,
            [
                {
                    kind: 'UpdateProperty',
                    entityType: 'EVSE',
                    entityId: 'DE*GEF*E1*1',
                    propertyName: 'maxPower',
                    oldValue: 22000,
                    newValue: 7400,
                },
            ],
            '2026-02-01T00:03:00.000Z',
            [base.gefSign],
        );

        const s1 = History.fromSnapshot(
            { commit: base.genesis.json, roamingNetwork: base.network.content },
            { unanchored: true },
        );
        s1.append(x.commit);
        s1.append(y.commit);
        expect(s1.tips).toHaveLength(2);
        const resolve1 = makeSignedCommit(
            x,
            [
                {
                    kind: 'UpdateProperty',
                    entityType: 'EVSE',
                    entityId: 'DE*GEF*E1*1',
                    propertyName: 'maxPower',
                    oldValue: 11000,
                    newValue: 7400,
                },
            ],
            '2026-02-01T00:04:00.000Z',
            [base.gefSign],
        );
        s1.append(resolve1.commit);
        expect(s1.tips).toHaveLength(1);

        const s2 = History.fromSnapshot(
            { commit: base.genesis.json, roamingNetwork: base.network.content },
            { unanchored: true },
        );
        s2.append(x.commit);
        s2.append(y.commit);
        const resolve2 = makeSignedCommit(
            y,
            [
                {
                    kind: 'UpdateProperty',
                    entityType: 'EVSE',
                    entityId: 'DE*GEF*E1*1',
                    propertyName: 'maxPower',
                    oldValue: 7400,
                    newValue: 11000,
                },
            ],
            '2026-02-01T00:05:00.000Z',
            [base.gefSign],
        );
        s2.append(resolve2.commit);
        expect(s2.tips).toHaveLength(1);

        // Exchange between s1 and s2: both criss-cross merges share common ancestors x and y, conflicting with @conflict!
        s1.appendAll([resolve2.commit, s2.head.commit]);
        expect(s1.tips).toHaveLength(2);
        expect(s1.conflicts).toHaveLength(1);
        expect(s1.conflicts[0]?.kind).toBe('DifferentValues');
        expect(isRecordWithConflict(s1.conflicts[0]?.base)).toBe(true);
    });
});

function isRecordWithConflict(value: unknown): boolean {
    return typeof value === 'object' && value !== null && CONFLICT_MARKER_PROPERTY in value;
}

describe('Audit fixes #1c, #2a-#2c, #4a, #4c in TypeScript', () => {
    it('refuses invalid basicConstraints DER (negative pathLenConstraint or pathLenConstraint with cA=FALSE, #1c)', () => {
        // Build minimal self-contained SPKI + X.509 v3 DER with crafted basicConstraints extension
        const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
        const spki = new Uint8Array(publicKey.export({ format: 'der', type: 'spki' }));
        const keyId = toHex(hash('sha256', spki));
        const keyB64 = toBase64(spki);

        const derLen = (n: number): number[] => (n < 128 ? [n] : n < 256 ? [0x81, n] : [0x82, n >> 8, n & 0xff]);
        const tlv = (tag: number, body: readonly number[]): number[] => [tag, ...derLen(body.length), ...body];
        const seq = (body: readonly number[]): number[] => tlv(0x30, body);

        // OIDs: ecdsa-with-SHA256 (1.2.840.10045.4.3.2), commonName (2.5.4.3), basicConstraints (2.5.29.19)
        const algId = seq([0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]);
        const name = seq([...tlv(0x31, seq([0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x04, 0x74, 0x65, 0x73, 0x74]))]);
        const time1 = tlv(0x17, [...Buffer.from('260101000000Z')]);
        const time2 = tlv(0x17, [...Buffer.from('300101000000Z')]);
        const validity = seq([...time1, ...time2]);

        const makeCertWithBC = (bcInnerBytes: readonly number[]): string => {
            const extn = seq([
                0x06,
                0x03,
                0x55,
                0x1d,
                0x13, // 2.5.29.19
                0x01,
                0x01,
                0xff, // critical TRUE
                ...tlv(0x04, bcInnerBytes),
            ]);
            const tbs = seq([
                ...tlv(0xa0, [0x02, 0x01, 0x02]), // v3
                0x02,
                0x01,
                0x01, // serial 1
                ...algId,
                ...name,
                ...validity,
                ...name,
                ...spki,
                ...tlv(0xa3, seq(extn)),
            ]);
            const sig = new Uint8Array(sign('sha256', Buffer.from(tbs), privateKey));
            const cert = seq([...tbs, ...algId, ...tlv(0x03, [0x00, ...sig])]);
            return toBase64(new Uint8Array(cert));
        };

        // Case 1: cA = TRUE (01 01 ff), pathLenConstraint = -1 (02 01 ff)
        const negPathCert = makeCertWithBC(seq([0x01, 0x01, 0xff, 0x02, 0x01, 0xff]));
        expect(() =>
            parseMeasurementPublicKey(
                {
                    '@id': keyId,
                    key: keyB64,
                    certificateChain: [negPathCert],
                },
                'spki-der',
            ),
        ).toThrow(/invalid basicConstraints extension/);

        // Case 2: cA omitted (FALSE), pathLenConstraint = 0 (02 01 00) -> forbidden by RFC 5280 4.2.1.9
        const nonCaWithPathCert = makeCertWithBC(seq([0x02, 0x01, 0x00]));
        expect(() =>
            parseMeasurementPublicKey(
                {
                    '@id': keyId,
                    key: keyB64,
                    certificateChain: [nonCaWithPathCert],
                },
                'spki-der',
            ),
        ).toThrow(MeasurementKeyError);
    });

    it('forbids changeSetSignatures on genesis/merge commits and empty changeSetSignatures on snapshots (#2a-#2c)', () => {
        const base = buildTestNetwork();

        // #2c: genesis commit signature naming changeSetSignatures
        const genWithCSS = clone(base.genesis.json);
        genWithCSS['signatures'] = [
            {
                role: 'roamingNetworkOperator',
                signedAt: '2026-01-01T00:00:00.000Z',
                algorithm: 'Ed25519',
                keyId: base.rnoSign.keyId,
                changeSetSignatures: [],
                value: 'AAAA',
            },
        ];
        expect(() => Commit.parse(genWithCSS)).toThrow(
            /A signature of a genesis commit must not name the property 'changeSetSignatures'!/,
        );

        // #2a: single-parent commit in a snapshot with empty changeSetSignatures: []
        const c1 = makeSignedCommit(
            { commit: base.genesis, network: base.network },
            [
                {
                    kind: 'UpdateProperty',
                    entityType: 'EVSE',
                    entityId: 'DE*GEF*E1*1',
                    propertyName: 'maxPower',
                    oldValue: 22000,
                    newValue: 11000,
                },
            ],
            '2026-02-01T00:01:00.000Z',
            [base.gefSign],
        );
        const c1EmptyCSSJson = clone(c1.commit.json);
        const emptySigMeta = {
            role: 'roamingNetworkOperator',
            signedAt: '2026-02-01T00:01:00.000Z',
            algorithm: 'Ed25519',
            keyId: base.rnoSign.keyId,
            changeSetSignatures: [] as string[],
        };
        const tempCommit = Commit.parse({ ...c1EmptyCSSJson, signatures: [{ ...emptySigMeta, value: 'AAAA' }] });
        const firstSig = tempCommit.signatures[0];
        if (firstSig === undefined) throw new Error('Expected signature');
        const realSigVal = base.rnoSign.signBytes(tempCommit.signingBytes(firstSig));
        const signedEmptyCommit = Commit.parse({
            ...c1EmptyCSSJson,
            signatures: [{ ...emptySigMeta, value: realSigVal }],
        });

        expect(() =>
            History.fromSnapshot(
                { commit: signedEmptyCommit.json, roamingNetwork: c1.network.content },
                { unanchored: true, verifyCommit: () => undefined },
            ),
        ).toThrow(/no signature of the change set is named/);
    });

    it('accepts compact raw-string TrustList near MAX_TRUST_LIST_SIZE without prettyJSON inflation (#4a)', () => {
        const curator = makeEd25519('curator-1');
        // ~60KB description repeated across entries so compact JSON is ~1.7 MiB (< 2 MiB) while prettyJSON exceeds 2 MiB:
        // Wait: even simpler, many small array/object keys inflate prettyJSON by >2x!
        const networks: JSONObject[] = [];
        for (let i = 0; i < 256; i++) {
            const netId = `rn-${String(i).padStart(3, '0')}`;
            const anchor = TrustAnchor.create(
                netId,
                [`https://poi-${String(i)}.example.org/RNs/${netId}`],
                [['f'.repeat(64)]],
                1,
            );
            networks.push({
                trustAnchor: without(anchor.toJSON(), '@context'),
                jurisdictions: [
                    'AUT',
                    'BEL',
                    'BGR',
                    'CHE',
                    'CYP',
                    'CZE',
                    'DEU',
                    'DNK',
                    'ESP',
                    'EST',
                    'FIN',
                    'FRA',
                    'GRC',
                    'HRV',
                    'HUN',
                    'IRL',
                    'ITA',
                    'LTU',
                    'LUX',
                    'NLD',
                ],
            });
        }

        // Pad localized issuer name so compact JSON is ~2.02 MiB (< 2 MiB = 2,097,152) while pretty-indented JSON is > 2.10 MiB:
        const padChunk = 'A'.repeat(68000);
        const nameObj: JSONObject = {};
        const langs = [
            'en',
            'de',
            'fr',
            'es',
            'it',
            'nl',
            'pl',
            'cs',
            'da',
            'sv',
            'fi',
            'no',
            'pt',
            'el',
            'hu',
            'ro',
            'bg',
            'hr',
            'sk',
            'sl',
            'et',
            'lv',
            'lt',
            'mt',
            'ga',
            'uk',
            'tr',
            'ja',
            'ko',
        ];
        for (const lang of langs) nameObj[lang] = padChunk;

        const listJSON: JSONObject = {
            '@context': TRUST_LIST_CONTEXT,
            issuer: {
                id: 'eu-curator',
                name: nameObj,
                identityKeys: [without(curator.pubJSON, '@context')],
            },
            sequence: 0,
            signedAt: '2026-06-01T00:00:00.000Z',
            validUntil: '2026-07-01T00:00:00.000Z',
            networks,
            signatures: [
                {
                    algorithm: 'Ed25519',
                    keyId: curator.keyId,
                    value: 'AAAA',
                },
            ],
        };

        const compact = canonicalJSON(listJSON);
        const compactBytes = new TextEncoder().encode(compact).length;
        const prettyBytes = new TextEncoder().encode(JSON.stringify(listJSON, null, 2)).length;
        expect(compactBytes).toBeLessThan(MAX_TRUST_LIST_SIZE);
        expect(prettyBytes).toBeGreaterThan(MAX_TRUST_LIST_SIZE);

        const parsed = TrustList.parse(compact);
        expect(parsed.issuer.id).toBe('eu-curator');
        expect(parsed.networks).toHaveLength(256);
    });

    it('defaults evaluatedAt to Date.now() when verifyCheckpointEvidenceRecord receives a bare TrustAnchor (#4c)', () => {
        const genesisSnap = published('QA-genesis.json');
        const rn = genesisSnap['roamingNetwork'] as JSONObject;
        const operator = rn['operator'] as JSONObject;
        const idKeys = operator['identityKeys'] as JSONObject[];
        const firstKeyRaw = idKeys[0]?.['@id'];
        const firstKeyId = typeof firstKeyRaw === 'string' ? firstKeyRaw : 'f'.repeat(64);
        const rnIdRaw = rn['@id'];
        const rnId = typeof rnIdRaw === 'string' ? rnIdRaw : 'QA';
        const anchor = TrustAnchor.create(rnId, [`https://poi.example.org/RNs/${rnId}`], [[firstKeyId]], 1);
        const cp1 = published('QA-checkpoint-1.json');

        // Build an evidence record whose createdAt is far in the future (year 2099)
        const unsigned = buildCheckpointEvidenceContent({
            roamingNetworkId: anchor.id,
            sourceEpoch: 1,
            targetEpoch: 2,
            sequence: 0,
            hashAlgorithm: 'sha512',
            signatureAlgorithms: ['Ed25519', 'ML-DSA-65'],
            checkpoints: [cp1],
            createdAt: '2099-01-01T00:00:00.000Z',
        });

        const futureRecord: JSONObject = {
            ...unsigned,
            signatures: [
                {
                    role: 'roamingNetworkOperator',
                    signedAt: '2099-01-01T00:00:00.000Z',
                    algorithm: 'Ed25519',
                    keyId: firstKeyId,
                    value: toBase64(new Uint8Array(64)),
                },
            ],
        };

        expect(() => verifyCheckpointEvidenceRecord(anchor, futureRecord, [cp1], { operator })).toThrow(POIError);
        expect(() => verifyCheckpointEvidenceRecord(anchor, futureRecord, [cp1], { operator })).toThrow(/in the future/);
    });
});
