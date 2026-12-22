import { expect, test } from 'vitest';
import { canonicalJSONBytes, hash, toHex } from '../src/index.ts';
import { applyChangeSet, applyMergeChanges, changeablePropertiesOf } from '../src/history/apply.ts';
import { buildChange } from '../src/history/elements.ts';
import { mergeChangeSetId } from '../src/history/merge.ts';
import type { JSONValue } from '../src/json/value.ts';
import { invalidReading } from '../src/network/reading.ts';
import { invalidReferences, whileChecking } from '../src/network/references.ts';
import { RoamingNetwork } from '../src/network/roamingNetwork.ts';
import { defined } from './helpers.ts';
import { rich } from './richNetwork.ts';

const digest = (json: JSONValue): string => toHex(hash('sha256', canonicalJSONBytes(json)));

function rename(before: RoamingNetwork, newValue: JSONValue): ReturnType<typeof applyMergeChanges> {
    const change = buildChange({
        kind: 'UpdateProperty',
        entityType: 'ChargingPool',
        entityId: 'DE*GEF*P1',
        propertyName: 'name',
        newValue,
    });
    const id = mergeChangeSetId('1'.repeat(64), '2'.repeat(64));
    return applyMergeChanges(before, [change], id, Date.parse('2026-12-22T00:00:00Z'));
}

test('replays a merge through the ordinary change path with the original content and change set digests', () => {
    const before = RoamingNetwork.parse(rich());
    const original = digest(before.content);
    const { network, changeSet } = rename(before, { en: 'New pool' });
    const replay = applyChangeSet(before, changeSet, { checkOwnership: false });

    // Captured from the unsplit implementation. Both paths must agree with the independent baseline.
    expect(changeSet.changes[0]?.oldValue).toEqual({ en: 'Jena Paradies' });
    expect(digest(changeSet.json)).toBe('211659e024bdff571c4f612831d130fd51206a699b926980a417a0e37914471a');
    expect(digest(network.content)).toBe('0bf29c6c2784d02a05d1dcfdb05266e45bbbbe2712fe6da6887e8bb2835a0fd4');
    expect(replay.content).toEqual(network.content);
    expect(digest(before.content)).toBe(original);
});

test('finishes party validation before checking the written value and isolates refused changes', () => {
    const before = RoamingNetwork.parse(rich());
    expect(() => rename(before, 42)).toThrow("Change 0: JSON property 'name' is not an object!");
    expect(() => rename(before, { EN: 'New pool' })).toThrow(
        `Change 0: the property 'name' of the charging pool 'DE*GEF*P1' is not given as the content holds it, '{"en":"New pool"}'!`,
    );
    expect(rename(before, { en: 'New pool' }).changeSet.changes[0]?.oldValue).toEqual({ en: 'Jena Paradies' });
});

test('preserves first refusal order across party and infrastructure readers', () => {
    const input = rich(({ network, evse }) => {
        network['parkingOperators'] = 5;
        evse['maxPower'] = 'bad';
    });
    for (const mode of ['version', 'change set'] as const) {
        expect(invalidReading(input, mode)).toBe('The parking operators must be a JSON array!');
    }
    delete input['parkingOperators'];
    expect(invalidReading(input)).toBe("Invalid value for 'maximum power'!");
    expect(invalidReading(rich())).toBeUndefined();
});

test('clears nested reference indexes on exceptions and resolves the same object again after edits', () => {
    const input = rich();
    const manufacturers = defined(input['chargingStationManufacturers']);
    expect(() =>
        whileChecking(() => {
            expect(invalidReferences(input, 'version')).toBeUndefined();
            throw new Error('interrupted review');
        }),
    ).toThrow('interrupted review');

    delete input['chargingStationManufacturers'];
    const reason =
        "The manufacturer 'GraphDefined' of the charging station template 'DE*GEF*ST_AC' is unknown in the roaming network!";
    expect(invalidReferences(input, 'change set')).toBe(reason);
    expect(invalidReferences(input, 'version')).toBe(
        `The given JSON representation of a roaming network is invalid: ${reason} (Parameter 'ChargingStationManufacturers')`,
    );
    input['chargingStationManufacturers'] = manufacturers;
    expect(invalidReferences(input, 'version')).toBeUndefined();
});

test('records the current value at each level of a merge and replays the complete batch', () => {
    const before = RoamingNetwork.parse(rich());
    const targets = [
        ['RoamingNetwork', 'QA', 'Quality Assurance'],
        ['RoamingNetworkOperator', 'OCC', 'Open Charging Cloud'],
        ['ChargingStationOperator', 'DE*GEF', 'GraphDefined Charging Solutions'],
        ['ChargingStationModel', 'GD-DC300', 'GraphDefined DC 300'],
        ['EnergyMeterTemplate', 'net-meter-template', 'Grid meter'],
        ['ParkingSpace', 'space-1', null],
        ['ChargingPool', 'DE*GEF*P1', 'Jena Paradies'],
        ['GridConnectionPoint', 'gcp-1', 'Connection 1'],
        ['ChargingPoolGroup', 'DE*GEF*PG_ALL', 'All'],
    ] as const;
    const pending = targets.map(([entityType, entityId]) => {
        expect(changeablePropertiesOf(entityType).has('name')).toBe(true);
        return buildChange({
            kind: 'UpdateProperty',
            entityType,
            entityId,
            propertyName: 'name',
            newValue: { en: 'Renamed' },
            ...(entityType === 'ChargingStationModel'
                ? { parentEntityType: 'ChargingStationManufacturer', parentEntityId: 'GraphDefined' }
                : {}),
        });
    });
    const { network, changeSet } = applyMergeChanges(before, pending, mergeChangeSetId('a', 'b'), 0);
    expect(changeSet.changes.map(change => change.oldValue)).toEqual(
        targets.map(([, , old]) => (old === null ? null : { en: old })),
    );
    expect(applyChangeSet(before, changeSet, { checkOwnership: false }).content).toEqual(network.content);
    expect(changeablePropertiesOf('Unknown').size).toBe(0);
});

test('removes a newly added group using its stamped value and drops the incoming lastChange', () => {
    const before = RoamingNetwork.parse(rich());
    const target = { entityType: 'ChargingPoolGroup', entityId: 'DE*GEF*PG_NEW' };
    const group = { '@id': target.entityId, chargingPoolIds: ['DE*GEF*P1'], name: { en: 'New' } };
    const pending = [
        buildChange({ ...target, kind: 'Add', newValue: { ...group, lastChange: '2025-01-01T00:00:00.000Z' } }),
        buildChange({ ...target, kind: 'Remove' }),
    ];
    const { network, changeSet } = applyMergeChanges(before, pending, mergeChangeSetId('a', 'b'), 0);
    const stamp = before.content['lastChange'];
    expect(changeSet.changes[0]?.newValue).toEqual(group);
    expect(changeSet.changes[1]?.oldValue).toEqual({ ...group, created: stamp, lastChange: stamp });
    expect(applyChangeSet(before, changeSet, { checkOwnership: false }).content).toEqual(network.content);
});
