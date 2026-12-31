import { describe, expect, it } from 'vitest';

import { lifecycle } from './conformance.ts';
import { defined } from './helpers.ts';

import { canonicalJSON } from '../src/json/canonical.ts';
import { asText, clone, get, isObject, without, type JSONObject } from '../src/json/value.ts';
import { parseJSON, parseJSONObject } from '../src/json/parse.ts';
import { redactArchiveSegment, verifyArchiveSegment, type ArchiveRedactionTarget } from '../src/verifier/archiveRedaction.ts';

/** Which commits the redaction of an archive segment redacts, and what each names as erased (SPECIFICATION.md 10.6). */
describe('What the redaction of an archive segment erases below its targets (SPECIFICATION.md 10.6)', () => {
    const vector = defined(lifecycle.archiveSegments.find(({ id }) => id === 'lifecycle-archive-unredacted-with-statements'));

    const POOL: ArchiveRedactionTarget = { entityType: 'ChargingPool', entityId: 'DE*GEF*P1' };
    const S1: ArchiveRedactionTarget = { entityType: 'ChargingStation', entityId: 'DE*GEF*S1' };
    const S2: ArchiveRedactionTarget = { entityType: 'ChargingStation', entityId: 'DE*GEF*S2' };
    const OPERATOR: ArchiveRedactionTarget = { entityType: 'ChargingStationOperator', entityId: 'DE*GEF' };

    const change = (kind: string, entityType: string, entityId: string, more: JSONObject = {}): JSONObject => ({
        kind,
        entityType,
        entityId,
        ...more,
    });
    const update = (entityType: string, entityId: string, more: JSONObject = {}): JSONObject =>
        change('UpdateProperty', entityType, entityId, { propertyName: 'name', newValue: { en: 'Jane Doe' }, ...more });
    const below = (parentEntityType: string, parentEntityId: string): JSONObject => ({ parentEntityType, parentEntityId });
    const add = (entityType: string, id: string, parent: JSONObject, more: JSONObject = {}): JSONObject =>
        change('Add', entityType, id, { ...parent, newValue: { '@id': id, ...more } });
    const remove = (entityType: string, id: string): JSONObject => change('Remove', entityType, id);

    /**
     * The archive segment of the vector, with a commit for each of the given changes instead of its own. A redaction
     * verifies no commit: it takes whatever says something of an erased entity.
     */
    const segmentOf = (...commits: readonly (readonly JSONObject[])[]): JSONObject => {
        const segment = parseJSONObject(vector.segment);
        segment['commits'] = commits.map((changes, index): JSONObject => ({
            '@id': String(index),
            changeSet: { changes: clone([...changes]) },
        }));
        return segment;
    };

    /** The entities each commit names as erased, by their identifications; undefined for one not redacted. */
    const erasedOf = (segment: JSONObject, ...targets: readonly ArchiveRedactionTarget[]): (string | undefined)[] => {
        const redacted = redactArchiveSegment(segment, targets, '2026-12-30T12:00:00.000Z');
        return (redacted['commits'] as JSONObject[]).map(commit => {
            const marker = get(commit, 'redacted');
            expect(isObject(marker)).toBe(get(commit, 'changeSet') === undefined);
            return isObject(marker)
                ? (marker['entities'] as JSONObject[])
                      .map(({ entityType, entityId }) => `${asText(entityType)} ${asText(entityId)}`)
                      .join()
                : undefined;
        });
    };

    const P1 = 'ChargingPool DE*GEF*P1';

    it('redacts what changes an entity below the target at any depth, naming its parent or not', () => {
        const segment = segmentOf(
            [update('ChargingStation', 'DE*GEF*S1')],
            [update('EVSE', 'DE*GEF*E1*1')],
            [update('EVSE', 'DE*GEF*E2*1', below('ChargingStation', 'DE*GEF*S2'))],
            [change('RemoveProperty', 'EVSE', 'DE*GEF*E2*1', { propertyName: 'maxPower' })],
        );

        expect(erasedOf(segment, S1)).toEqual(['ChargingStation DE*GEF*S1', 'ChargingStation DE*GEF*S1', undefined, undefined]);
        expect(erasedOf(segment, S2)).toEqual([undefined, undefined, 'ChargingStation DE*GEF*S2', 'ChargingStation DE*GEF*S2']);
        expect(erasedOf(segment, POOL)).toEqual([P1, P1, P1, P1]);
        expect(erasedOf(segment, OPERATOR)).toEqual(Array(4).fill('ChargingStationOperator DE*GEF'));
        expect(erasedOf(segment, S2, S1)).toEqual([
            'ChargingStation DE*GEF*S1',
            'ChargingStation DE*GEF*S1',
            'ChargingStation DE*GEF*S2',
            'ChargingStation DE*GEF*S2',
        ]);
    });

    it('leaves what changes a sibling, what embeds the target or another party alone', () => {
        const segment = segmentOf(
            [update('ChargingStation', 'DE*GEF*S2')],
            [update('ChargingPool', 'DE*GEF*P1')],
            [update('ChargingStationOperator', 'DE*GEF')],
            [add('ChargingTariff', 'DE*GEF*T9', {})],
            // Another party of the same identification.
            [update('GridOperator', 'DE*GEF')],
            [update('RoamingNetwork', 'rn1')],
        );

        expect(erasedOf(segment, S1)).toEqual(Array(6).fill(undefined));
        expect(erasedOf(segment, POOL)).toEqual([P1, P1, undefined, undefined, undefined, undefined]);
        expect(erasedOf(segment, OPERATOR).map(erased => erased !== undefined)).toEqual([true, true, true, true, false, false]);
    });

    it('follows what the commits of the segment add, remove and move', () => {
        const segment = segmentOf(
            [add('ChargingStation', 'DE*GEF*S3', below('ChargingPool', 'DE*GEF*P1'), { EVSEs: [{ '@id': 'DE*GEF*E3*1' }] })],
            [update('EVSE', 'DE*GEF*E3*1')],
            [add('ChargingPool', 'DE*GEF*P2', {})],
            [
                remove('ChargingStation', 'DE*GEF*S3'),
                add('ChargingStation', 'DE*GEF*S3', below('ChargingPool', 'DE*GEF*P2'), { EVSEs: [{ '@id': 'DE*GEF*E3*1' }] }),
            ],
            // Below another charging pool from here on.
            [update('EVSE', 'DE*GEF*E3*1')],
            [update('ChargingStation', 'DE*GEF*S3')],
        );

        expect(erasedOf(segment, POOL)).toEqual([P1, P1, undefined, P1, undefined, undefined]);
        expect(
            erasedOf(segment, { entityType: 'ChargingPool', entityId: 'DE*GEF*P2' }).map(erased => erased !== undefined),
        ).toEqual([false, false, true, true, true, true]);
    });

    it('knows an entity in every spelling its type considers equal', () => {
        const segment = segmentOf(
            [update('EVSE', 'DEGEFE1*1')],
            [add('ChargingStation', 'DE*GEF*S3', below('ChargingPool', 'DEGEFP1'))],
            [update('ChargingStation', 'de*gef*s3')],
        );

        expect(erasedOf(segment, POOL)).toEqual([P1, P1, P1]);
        expect(erasedOf(segment, S2)).toEqual([undefined, undefined, undefined]);
    });

    it('takes an entity as below the target where the segment no longer says what embeds it', () => {
        const first = redactArchiveSegment(
            segmentOf([add('ChargingStation', 'DE*GEF*S3', below('ChargingPool', 'DE*GEF*P1'))], [update('EVSE', 'DE*GEF*E2*1')]),
            [S1, { entityType: 'ChargingStation', entityId: 'DE*GEF*S3' }],
            '2026-12-30T12:00:00.000Z',
        );
        const segment: JSONObject = {
            ...first,
            commits: [
                ...(first['commits'] as JSONObject[]),
                // As 0.9.0 left it: of a station no longer in the base, or added by a commit that is redacted.
                { '@id': '2', changeSet: { changes: [update('EVSE', 'DE*GEF*E1*1')] } },
                { '@id': '3', changeSet: { changes: [update('ChargingStation', 'DE*GEF*S3')] } },
                { '@id': '4', changeSet: { changes: [update('EVSE', 'DE*GEF*E7*1', below('ChargingStation', 'DE*GEF*S7'))] } },
            ],
        };

        expect(erasedOf(segment, POOL)).toEqual([expect.any(String), P1, P1, P1, P1]);
        // A station known to be another one is not below this one; an EVSE of a station not known may be.
        expect(
            erasedOf(segment, S2)
                .slice(1)
                .map(erased => erased !== undefined),
        ).toEqual([true, true, false, false]);
        // Not below an operator its identification does not name, nor below what can not embed it.
        expect(erasedOf(segment, { entityType: 'ChargingStationOperator', entityId: 'DE*ABC' }).slice(1)).toEqual(
            Array(4).fill(undefined),
        );
        expect(erasedOf(segment, { entityType: 'GridOperator', entityId: 'DE*GEF' }).slice(1)).toEqual(Array(4).fill(undefined));
    });

    it('verifies the segment as before against its checkpoints, once redacted', () => {
        const checkpoints = (vector.checkpoints ?? []).map(checkpoint => parseJSON(checkpoint));
        const given = verifyArchiveSegment(parseJSONObject(vector.segment), checkpoints);
        const redacted = redactArchiveSegment(parseJSONObject(vector.segment), [OPERATOR], '2026-12-30T12:00:00.000Z');
        const verified = verifyArchiveSegment(redacted, checkpoints);

        expect(verified).toEqual({ ...given, baseRedacted: true, redactedCommitIds: verified.redactedCommitIds });
        expect(verified.redactedCommitIds).not.toHaveLength(0);
        expect(JSON.stringify(redacted['commits'])).not.toMatch(/DE\*GEF\*/u);
    });

    it('redacts a base redacted already further, its root still the effective tree of its commit', () => {
        const checkpoints = (vector.checkpoints ?? []).map(checkpoint => parseJSON(checkpoint));
        const given = parseJSONObject(vector.segment);
        const redacted = (segment: JSONObject, ...targets: readonly ArchiveRedactionTarget[]): JSONObject =>
            redactArchiveSegment(segment, targets, '2026-12-30T12:00:00.000Z');
        const baseOf = (segment: JSONObject): string => canonicalJSON(segment['base'] as JSONObject);
        const evse = (id: string): ArchiveRedactionTarget => ({ entityType: 'EVSE', entityId: id });
        /** Whether the array of the given kind is given by its root only. */
        const rootOnly = (segment: JSONObject, property: string): boolean =>
            baseOf(segment).includes(`"${property}":{"@merkleRoot"`);

        const E1 = evse('DE*GEF*E1*1');
        const E3 = evse('DE*GEF*E1*3');
        const E5 = evse('DE*GEF*E1*5');

        for (const targets of [
            // The last station of an array, one of a partial array, all of one, one after the other, and what embeds them.
            [S2, S1],
            [E1, E5],
            [E1, E3, E5],
            [E1, S1],
            [E1, POOL],
            [S1, evse('DE*GEF*E2*1')],
            [S2, E3, OPERATOR],
        ]) {
            const label = targets.map(({ entityId }) => entityId).join(', ');
            let segment = given;

            for (const target of targets) {
                segment = redacted(segment, target);
                expect(baseOf(segment), label).not.toContain(`"${target.entityId}"`);
                expect(verifyArchiveSegment(segment, checkpoints).baseRedacted, label).toBe(true);
            }

            // As if all had been redacted at once.
            expect(segment['base'], label).toEqual(redacted(given, ...targets)['base']);
        }

        expect(rootOnly(redacted(redacted(given, S2), S1), 'chargingStations')).toBe(true);
        expect(rootOnly(redacted(redacted(redacted(given, E1), E3), E5), 'EVSEs')).toBe(true);
        expect(rootOnly(redacted(redacted(given, E1), E3), 'EVSEs')).toBe(false);

        // The same again, or nothing it names: as it was.
        const once = redacted(given, S2);
        expect(redacted(once, S2)['base']).toEqual(once['base']);
        expect(redacted(once, evse('DE*GEF*E9*9'))['base']).toEqual(once['base']);
    });

    it('reads the hash algorithm of a base redacted already as verifying does, and refuses a base that is none', () => {
        const once = redactArchiveSegment(parseJSONObject(vector.segment), [S2], '2026-12-30T12:00:00.000Z');
        const again = (change: (base: JSONObject) => void): JSONObject => {
            const segment = clone(once);
            change(segment['base'] as JSONObject);
            return redactArchiveSegment(segment, [S1], '2026-12-30T12:00:00.000Z')['base'] as JSONObject;
        };

        const base = again(() => undefined);
        expect(base['hashAlgorithm']).toBe('sha256');
        const leftOut = again(json => {
            delete json['hashAlgorithm'];
        });
        expect(leftOut).toEqual(without(base, 'hashAlgorithm'));

        expect(() =>
            again(json => {
                json['hashAlgorithm'] = null;
            }),
        ).toThrow("Redacted archive segment base requires a valid 'hashAlgorithm'!");
        expect(() =>
            again(json => {
                (json['prunedRoamingNetwork'] as JSONObject)['chargingStationOperators'] = {};
            }),
        ).toThrow('is neither complete, nor pruned, nor partial!');
    });

    it('refuses to erase the roaming network or its operator, also of a segment redacted already', () => {
        const segment = parseJSONObject(vector.segment);
        const erasedAt = '2026-12-30T12:00:00.000Z';
        const network = (segment['base'] as JSONObject)['roamingNetwork'] as JSONObject;
        const operatorId = asText((network['operator'] as JSONObject)['@id']);

        for (const given of [segment, redactArchiveSegment(segment, [S2], erasedAt)]) {
            const before = canonicalJSON(given);

            for (const [entityType, entityId] of [
                ['RoamingNetwork', asText(network['@id'])],
                ['RoamingNetworkOperator', operatorId],
                // Whichever it is: nothing is given back as redacted.
                ['RoamingNetworkOperator', 'DE*XXX'],
            ] as const) {
                const refusal = `The ${entityType} '${entityId}' can not be erased from an archive segment, as its base is verified with it!`;
                expect(() => redactArchiveSegment(given, [{ entityType, entityId }], erasedAt)).toThrow(refusal);
                expect(() => redactArchiveSegment(given, [S1, { entityType, entityId }], erasedAt)).toThrow(refusal);
            }

            expect(canonicalJSON(given)).toBe(before);

            // Every other party can be erased, and the segment is still verified.
            const redacted = redactArchiveSegment(given, [S1, OPERATOR], erasedAt);
            const checkpoints = (vector.checkpoints ?? []).map(checkpoint => parseJSON(checkpoint));
            expect(verifyArchiveSegment(redacted, checkpoints).baseRedacted).toBe(true);
        }
    });

    it('refuses a base or a batch naming what nobody reads, when redacting as when verifying', () => {
        const segment = parseJSONObject(vector.segment);
        const erasedAt = '2026-12-30T12:00:00.000Z';

        for (const given of [segment, redactArchiveSegment(segment, [S2], erasedAt)]) {
            // What a snapshot holds is taken.
            const known = { ...given, base: { ...(given['base'] as JSONObject), attestations: [], keyStatements: [] } };
            expect(redactArchiveSegment(known, [S1], erasedAt)['base']).toHaveProperty('attestations', []);

            const base = { ...given, base: { ...(given['base'] as JSONObject), comment: 'Jane Doe' } };
            const inBase = "An archive segment base must not name the property 'comment'!";
            expect(() => redactArchiveSegment(base, [S1], erasedAt)).toThrow(inBase);
            expect(() => verifyArchiveSegment(base)).toThrow(inBase);

            for (const kind of ['price', 'status']) {
                const batches = kind === 'price' ? 'checkpointPriceStatements' : 'checkpointStatusStatements';
                const [first, ...others] = given[batches] as JSONObject[];
                const batch = { ...given, [batches]: [{ ...first, comment: 'Jane Doe' }, ...others] };
                const inBatch = `An archived ${kind}Statements entry must not name the property 'comment'!`;
                expect(() => redactArchiveSegment(batch, [S1], erasedAt)).toThrow(inBatch);
            }
        }
    });
});
