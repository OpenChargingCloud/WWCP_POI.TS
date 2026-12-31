import { describe, expect, it } from 'vitest';

import { lifecycle } from './conformance.ts';
import { defined } from './helpers.ts';

import { toHex } from '../src/encoding/text.ts';
import { ArchiveSegment } from '../src/history/archive.ts';
import { clone, type JSONObject, type JSONValue } from '../src/json/value.ts';
import { parseJSON, parseJSONObject } from '../src/json/parse.ts';
import { auditPath } from '../src/merkle.ts';
import { prunedDigest, type TreeNodeKind } from '../src/network/tree.ts';
import { ChargingStationProof, PROOF_CONTEXT } from '../src/proofs/stationProof.ts';
import { verifyAbsenceProofAgainstETag, type VerifiedAbsenceProof } from '../src/verifier/absenceProof.ts';
import { verifyArchiveSegment, type VerifiedArchiveSegment } from '../src/verifier/archiveRedaction.ts';

describe('The child arrays of a proof of absence (SPECIFICATION.md 14.12)', () => {
    const evse = (id: string): JSONObject => ({ '@id': id });
    const station = (id: string, ...evses: readonly string[]): JSONObject => ({ '@id': id, EVSEs: evses.map(evse) });

    /** The given children partially, each a leaf of an array of all of them. */
    const partially = (children: readonly JSONObject[], kind: TreeNodeKind, indices = children.map((_, i) => i)): JSONObject => {
        const digests = children.map(child => prunedDigest(child, kind, 'sha256').digest);
        return {
            '@size': children.length,
            '@leaves': indices.map(index => ({
                '@index': index,
                '@auditPath': auditPath('sha256', digests, index).map(digest => toHex(digest)),
                '@entity': defined(children[index]),
            })),
        };
    };

    /** What a proof giving these charging stations of a pool says of an EVSE of the given one, its root being trusted. */
    const absence = (chargingStations: JSONValue, evseId: string, stationId = 'DE*GEF*S1'): VerifiedAbsenceProof => {
        const proof = ChargingStationProof.parse({
            '@context': PROOF_CONTEXT,
            hashAlgorithm: 'sha256',
            commitId: 'ab'.repeat(32),
            revision: 0,
            roamingNetwork: {
                '@id': 'rn1',
                chargingStationOperators: [{ '@id': 'DE*GEF', chargingPools: [{ '@id': 'DE*GEF*P1', chargingStations }] }],
            },
        });
        return verifyAbsenceProofAgainstETag('rn1', proof.calculate().eTag, proof, {
            path: [
                { childArray: 'chargingStationOperators', id: 'DE*GEF' },
                { childArray: 'chargingPools', id: 'DE*GEF*P1' },
                { childArray: 'chargingStations', id: stationId },
            ],
            childArray: 'EVSEs',
            targetIds: [evseId],
        });
    };

    const S1 = station('DE*GEF*S1', 'DE*GEF*E1*1');
    const S1_AGAIN = station('DE*GEF*S1', 'DE*GEF*E1*2');
    const S2 = station('DE*GEF*S2', 'DE*GEF*E2*1');

    it('proves an EVSE absent below a station of an array in strict order, given completely or partially', () => {
        for (const stations of [[S1, S2], partially([S1, S2], 'chargingStation')]) {
            expect(absence(stations, 'DE*GEF*E1*2').resolutions).toEqual([
                { targetId: 'DE*GEF*E1*2', proofForm: 'complete-array', arraySize: 1 },
            ]);
            expect(() => absence(stations, 'DE*GEF*E1*1')).toThrow("Target 'DE*GEF*E1*1' is present");
            expect(absence(stations, 'DE*GEF*E1*2', 'DE*GEF*S3').absentAncestor?.absentId).toBe('DE*GEF*S3');
        }
    });

    it('refuses a step below an absent ancestor that is no trimmed text of at least one character', () => {
        const proof = ChargingStationProof.parse({
            '@context': PROOF_CONTEXT,
            hashAlgorithm: 'sha256',
            commitId: 'ab'.repeat(32),
            revision: 0,
            roamingNetwork: { '@id': 'rn1', chargingStationOperators: [{ '@id': 'DE*GEF' }] },
        });
        const absent = (poolId: string): VerifiedAbsenceProof =>
            verifyAbsenceProofAgainstETag('rn1', proof.calculate().eTag, proof, {
                path: [
                    { childArray: 'chargingStationOperators', id: 'DE*ABC' },
                    { childArray: 'chargingPools', id: poolId },
                ],
                childArray: 'chargingStations',
                targetIds: ['DE*ABC*S1'],
            });

        expect(absent('DE*ABC*P1').absentAncestor?.absentId).toBe('DE*ABC');
        for (const poolId of [' DE*ABC*P1', 'DE*ABC*P1 ', ' ', ''])
            expect(() => absent(poolId), JSON.stringify(poolId)).toThrow('Invalid absence proof path step!');
    });

    it('refuses a path through an array naming an entity twice or out of order, given completely or partially', () => {
        for (const stations of [
            [S1, S1_AGAIN],
            [S1_AGAIN, S1],
            [S2, S1],
            // Out of order only behind the station of the path.
            [S1, station('DE*GEF*S3'), S2],
        ])
            // Also where the station of the path is in none of them.
            for (const stationId of ['DE*GEF*S1', 'DE*GEF*S9']) {
                expect(() => absence(stations, 'DE*GEF*E1*2', stationId)).toThrow(
                    "Complete child array 'chargingStations' is not in strict ordinal @id order!",
                );
                expect(() => absence(partially(stations, 'chargingStation'), 'DE*GEF*E1*2', stationId)).toThrow(
                    "Partial child array 'chargingStations' leaves are not in strict index and ordinal @id order!",
                );
            }
    });

    it('refuses a path through an array giving something without an @id', () => {
        const unnamed: JSONObject = { name: { en: 'S1' } };

        expect(() => absence([S1, unnamed], 'DE*GEF*E1*2')).toThrow(
            "Invalid element in complete child array 'chargingStations'!",
        );
        expect(() => absence(partially([S1, unnamed], 'chargingStation'), 'DE*GEF*E1*2')).toThrow(
            "Invalid leaf in partial child array 'chargingStations'!",
        );
    });

    it('takes an empty array given completely as one that contains no target', () => {
        expect(absence([{ '@id': 'DE*GEF*S1', EVSEs: [] }], 'DE*GEF*E1*2').resolutions).toEqual([
            { targetId: 'DE*GEF*E1*2', proofForm: 'complete-array', arraySize: 0 },
        ]);
        expect(absence([], 'DE*GEF*E1*2').absentAncestor).toEqual({
            stepIndex: 2,
            childArray: 'chargingStations',
            absentId: 'DE*GEF*S1',
            proofForm: 'complete-array',
            arraySize: 0,
        });
    });

    it('refuses an array given only by its root as a hidden one', () => {
        const { digest } = prunedDigest({ '@id': 'DE*GEF*S1', EVSEs: [] }, 'chargingStation', 'sha256');
        expect(() =>
            absence([{ '@id': 'DE*GEF*S1', EVSEs: { '@merkleRoot': toHex(digest), '@size': 1 } }], 'DE*GEF*E1*2'),
        ).toThrow('is pruned');
    });
});

describe('The writing of an archive segment (SPECIFICATION.md 10.6)', () => {
    const vector = (id: string): { segment: JSONObject; checkpoints: readonly JSONValue[] } => {
        const found = defined(lifecycle.archiveSegments.find(candidate => candidate.id === id));
        return {
            segment: parseJSONObject(found.segment),
            checkpoints: (found.checkpoints ?? []).map(checkpoint => parseJSON(checkpoint)),
        };
    };
    const verified = (id: string, change: (segment: JSONObject) => void): VerifiedArchiveSegment => {
        const { segment, checkpoints } = vector(id);
        const changed = clone(segment);
        change(changed);
        return verifyArchiveSegment(changed, checkpoints);
    };

    const PRUNED = 'lifecycle-archive-pre-redacted-verified';
    const base = (segment: JSONObject): JSONObject => segment['base'] as JSONObject;

    it('reads the hashAlgorithm of a pruned base left out as the one of the effective tree of its commit', () => {
        const given = verified(PRUNED, segment => {
            expect(base(segment)['hashAlgorithm']).toBe('sha256');
        });
        const leftOut = verified(PRUNED, segment => {
            delete base(segment)['hashAlgorithm'];
        });
        expect(leftOut).toEqual(given);
        expect(leftOut.baseRedacted).toBe(true);
    });

    it('refuses a hashAlgorithm of a pruned base that is null, unknown or another one', () => {
        for (const hashAlgorithm of [null, 'sha1', '', 256])
            expect(() =>
                verified(PRUNED, segment => {
                    base(segment)['hashAlgorithm'] = hashAlgorithm;
                }),
            ).toThrow("Redacted archive segment base requires a valid 'hashAlgorithm'!");
        expect(() =>
            verified(PRUNED, segment => {
                base(segment)['hashAlgorithm'] = 'sha512';
            }),
        ).toThrow();
    });

    it('takes a segment without archived statements, and refuses one giving them as an empty array', () => {
        const WITH = 'lifecycle-archive-unredacted-with-statements';

        for (const property of ['checkpointPriceStatements', 'checkpointStatusStatements']) {
            const without = (segment: JSONObject): void => {
                expect(segment[property]).toHaveLength(1);
                Reflect.deleteProperty(segment, property);
            };
            const empty = (segment: JSONObject): void => {
                segment[property] = [];
            };

            verified(WITH, without);
            expect(() => verified(WITH, empty)).toThrow(`${property} must be a non-empty array when present!`);

            const { segment } = vector(WITH);
            expect(ArchiveSegment.parse(segment)).toHaveProperty(property, segment[property]);
            without(segment);
            expect(ArchiveSegment.parse(segment)).toHaveProperty(property, []);
            empty(segment);
            expect(() => ArchiveSegment.parse(segment)).toThrow(`${property} must be a non-empty array when present!`);
        }
    });
});
