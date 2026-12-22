import { describe, expect, it } from 'vitest';

import { rich } from './richNetwork.ts';

import { hash } from '../src/crypto/hash.ts';
import { toHex } from '../src/encoding/text.ts';
import { applyChangeSet, checkOwnership } from '../src/history/apply.ts';
import { canonicalJSONBytes } from '../src/json/canonical.ts';
import { ChangeSet, CHANGE_SET_CONTEXT, changeSetIdentification } from '../src/history/changeSet.ts';
import { etagToJSON } from '../src/etags.ts';
import { RoamingNetwork } from '../src/network/roamingNetwork.ts';
import type { JSONObject } from '../src/json/value.ts';

// Changes of the infrastructure of a charging station operator naming it in every spelling its identification type
// considers equal, e.g. `DEGEFP1` for `DE*GEF*P1`, as WWCP_POI3 finds it (RoamingNetwork.InfrastructureChanges.cs,
// `StoredId`): the entity, its parent and its operator, and who must sign the change. The words are those of WWCP_POI
// 8b0580f for the same changes of the same version (`TryApplyPendingChangeSet`, `TryCheckCoSigning`), the after ETags
// those of WWCP_POI 9634070 (`TryApplyPendingChangeSet`).

const AT = '2026-11-05T10:00:00.000Z';
const before = RoamingNetwork.parse(rich());
const name = { en: 'Renamed' };

/** The JSON of a change set of the given changes at AT, unsigned, leading to the version of the given ETags, else to the one before. */
function changeSetJSON(changes: JSONObject[], after?: readonly [string, string]): JSONObject {
    const beforeETags = before.changeSetETags().map(eTag => etagToJSON(eTag));
    return {
        '@context': CHANGE_SET_CONTEXT,
        roamingNetworkId: before.id,
        createdAt: AT,
        changes,
        beforeETags,
        afterETags:
            after === undefined
                ? beforeETags
                : [
                      ['json', 'sha256', 'hex', after[0]],
                      ['cbor', 'sha256', 'hex', after[1]],
                  ],
    };
}

/** A change set of the given changes, identified by its content. */
function changeSetOf(changes: JSONObject[], after?: readonly [string, string]): ChangeSet {
    const json = changeSetJSON(changes, after);
    json['@id'] = changeSetIdentification(json);
    return ChangeSet.parse(json);
}

/** The version the given changes lead to, as WWCP_POI3 calculated its ETags. */
const applied = (changes: JSONObject[], after: readonly [string, string]): RoamingNetwork =>
    applyChangeSet(before, changeSetOf(changes, after), { checkOwnership: false });

/** Why something is refused, word for word. */
function refused(action: () => unknown): string {
    try {
        action();
    } catch (e) {
        return e instanceof Error ? e.message : String(e);
    }
    return 'taken';
}

/** Why the given changes are refused, before their after ETags are looked at. */
const refusal = (changes: JSONObject[]): string =>
    refused(() => applyChangeSet(before, changeSetOf(changes), { checkOwnership: false }));

/** Who must sign the given changes: the refusal of them unsigned. */
const owners = (changes: JSONObject[]): string =>
    refused(() => {
        checkOwnership(before, changeSetOf(changes));
    });

const update = (entityType: string, entityId: string, parent: JSONObject = {}): JSONObject => ({
    kind: 'UpdateProperty',
    entityType,
    entityId,
    propertyName: 'name',
    newValue: name,
    ...parent,
});

const add = (
    entityType: string,
    entityId: string,
    newValue: JSONObject,
    parentEntityType?: string,
    parentEntityId?: string,
): JSONObject => ({
    kind: 'Add',
    entityType,
    entityId,
    newValue,
    ...(parentEntityType === undefined ? {} : { parentEntityType, parentEntityId }),
});

const group = (id: string): JSONObject => ({ '@id': id, name: { en: 'G' }, EVSEIds: ['DE*GEF*E1*1'] });

describe('Infrastructure named in every spelling its identification type considers equal', () => {
    it('changed as the entity of the identification it is kept with', () => {
        // Without the stars of the operator, in lower case where the type compares without case.
        for (const id of ['DE*GEF*P1', 'DEGEFP1', 'DEGEF*P1', 'degefP1'])
            applied(
                [update('ChargingPool', id)],
                [
                    '3229ea5579a6720e05c87a3302d6f05e6ec96632fa6251feadf721ef874a14e3',
                    '34b9e53db37e00f8dc5f4cc40a4eb264f05e5951f5b23efdde51e86bad85462e',
                ],
            );

        // The stars of a suffix do not count.
        for (const id of ['DE*GEF*E1*1', 'DEGEFE11', 'DE*GEF*E11'])
            applied(
                [update('EVSE', id)],
                [
                    'fb0afe29fafa545cc02fb9236e7c41a23539be06b3d8c8cc9611158516cf5200',
                    'ee480bafe1896e1985b129b80846213dbd62254d507a597274d349cbf9f6615c',
                ],
            );

        for (const id of ['DE*GEF*T_AC', 'DE*GEF*T_A*C', 'DEGEFT_AC'])
            applied(
                [update('ChargingTariff', id)],
                [
                    '49dad90646dd95a772b06c2cba90f3c0551816ac59f4f0b2de96a177964c5e4c',
                    '5e73b16adda3c47fb3299c474a98008170fef52c7fd0f1f7dc97ad24c656de09',
                ],
            );

        applied(
            [{ kind: 'Remove', entityType: 'ChargingTariffGroup', entityId: 'DEGEFTG_ALL' }],
            [
                'eb495e2c8470edc079eb403334b434c609a51031bff4153d50c6d579b41faa80',
                '50bde1e5b2446de6588e5d821bacfe8fb597572a0adbc66907f02997e0910064',
            ],
        );

        // Added by one change, changed by the next in another spelling.
        applied(
            [
                add('EVSEGroup', 'DE*GEF*EG9', group('DE*GEF*EG9')),
                { kind: 'UpdateProperty', entityType: 'EVSEGroup', entityId: 'DEGEFEG9', propertyName: 'name', newValue: name },
            ],
            [
                'ff38cae327e7f25639eba84d34a0d1ed5fe84b9824edd019723600e80482626c',
                'ed0ac25edeb1d0077f5be95ebbd8161b0b5f9e409469cb70e104a61661f36339',
            ],
        );
    });

    it('below its parent, in every spelling of the parent', () => {
        applied(
            [update('ChargingStation', 'DE*GEF*S1', { parentEntityType: 'ChargingPool', parentEntityId: 'DEGEFP1' })],
            [
                'd4631bf6b0c666b1200b4c87ce23e7351454b7817aebbae075d77877d5e96dd1',
                '5a2cb3f4d300743667bcc29e92f37a6371a19cec4a0771817faacb0f7d1ee77c',
            ],
        );

        for (const operator of ['DE*GEF', 'DEGEF', 'de*gef', ' DE*GEF'])
            applied(
                [add('EVSEGroup', 'DE*GEF*EG9', group('DE*GEF*EG9'), 'ChargingStationOperator', operator)],
                [
                    'c617d783f021e3be9afb00d706afed124684962b877b230ab1b1b3e55798a176',
                    'b189a4d57a604a1caa6eb1598aedad79efb2b4e4d2ea51dbf20075aeb34b60db',
                ],
            );

        for (const pool of ['DE*GEF*P1', 'DEGEFP1', 'de*gef*P1'])
            applied(
                [add('ChargingStation', 'DE*GEF*S9', { '@id': 'DE*GEF*S9' }, 'ChargingPool', pool)],
                [
                    '7f23971c0babbd210d9a0bf1a136854d13fba8805780b70028801b408d2ac2ab',
                    '922f902c5c4b022a1faae061942be64c7430754e726526f934b8c4b8702f6177',
                ],
            );
    });

    it('trimmed as read: its kind, entity type and identification, which its identification is of', () => {
        applied(
            [
                {
                    kind: ' UpdateProperty',
                    entityType: 'ChargingPool ',
                    entityId: ' DE*GEF*P1',
                    propertyName: 'name',
                    newValue: name,
                },
            ],
            [
                '3229ea5579a6720e05c87a3302d6f05e6ec96632fa6251feadf721ef874a14e3',
                '34b9e53db37e00f8dc5f4cc40a4eb264f05e5951f5b23efdde51e86bad85462e',
            ],
        );

        // Identified by them untrimmed, the SHA-256 of its canonical JSON as given, it is identified otherwise.
        const json = changeSetJSON([update('ChargingPool', ' DE*GEF*P1')]);
        const given = toHex(hash('sha256', canonicalJSONBytes(json)));
        json['@id'] = given;

        expect(refused(() => ChangeSet.parse(json))).toBe(
            `The change set '${given}' is not identified by its content, '${changeSetIdentification(json)}'!`,
        );
    });
});

describe('Infrastructure changes refused in the words of WWCP_POI3', () => {
    it('of an identification its type does not read, or of an operator that does not exist', () => {
        // The letter of a charging pool is upper case.
        expect(refusal([update('ChargingPool', 'de*gef*p1')])).toBe(
            "Change 0: invalid charging pool identification 'de*gef*p1'!",
        );
        expect(refusal([update('ChargingPool', 'DE*XXX*P1')])).toBe(
            "Change 0: the charging station operator 'DE*XXX' of the charging pool 'DE*XXX*P1' does not exist!",
        );
        expect(
            refusal([update('ChargingStation', 'DE*GEF*S1', { parentEntityType: 'ChargingPool', parentEntityId: 'de*gef*p1' })]),
        ).toBe(
            "Change 0: the charging station 'DE*GEF*S1' belongs to ChargingPool 'DE*GEF*P1', not to ChargingPool 'de*gef*p1'!",
        );
        expect(
            refusal([
                update('ChargingPool', 'DE*GEF*P1', { parentEntityType: 'ChargingStationOperator', parentEntityId: 'de-gef' }),
            ]),
        ).toBe(
            "Change 0: the charging pool 'DE*GEF*P1' belongs to ChargingStationOperator 'DE*GEF', not to ChargingStationOperator 'de-gef'!",
        );
    });

    it('added without its parent, below a parent that does not exist, or named otherwise than its type writes it', () => {
        expect(refusal([add('ChargingStation', 'DE*GEF*S9', { '@id': 'DE*GEF*S9' }, 'ChargingStationOperator', 'DE*GEF')])).toBe(
            "Change 0: adding the charging station 'DE*GEF*S9' needs its ChargingPool as its parent!",
        );
        expect(refusal([add('EVSE', 'DE*GEF*E1*9', { '@id': 'DE*GEF*E1*9' })])).toBe(
            "Change 0: adding the EVSE 'DE*GEF*E1*9' needs its ChargingStation as its parent!",
        );
        expect(refusal([add('ChargingStation', 'DE*GEF*S9', { '@id': 'DE*GEF*S9' }, 'ChargingPool', 'DE*GEF*P9')])).toBe(
            "Change 0: the charging pool 'DE*GEF*P9' of the charging station 'DE*GEF*S9' does not exist!",
        );
        expect(refusal([add('EVSE', 'DE*GEF*E1*9', { '@id': 'DE*GEF*E1*9' }, 'ChargingStation', 'DE*GEF*S9')])).toBe(
            "Change 0: the charging station 'DE*GEF*S9' of the EVSE 'DE*GEF*E1*9' does not exist!",
        );
        expect(refusal([add('EVSEGroup', 'DEGEFEG9', group('DEGEFEG9'))])).toBe(
            'Change 0: the EVSE group \'DEGEFEG9\' to add is not given as the content holds it, \'{"@id":"DE*GEF*EG9","EVSEIds":["DE*GEF*E1*1"],"name":{"en":"G"}}\'!',
        );
    });

    it('signed by the operator its identification names, whether it exists or not', () => {
        expect(owners([update('ChargingPool', 'DEGEFP1')])).toBe(
            "Change 0: UpdateProperty of the ChargingPool 'DEGEFP1' ('name') needs a signature by a signing key of the ChargingStationOperator 'DE*GEF'!",
        );
        expect(owners([update('ChargingPool', 'DE*XXX*P1')])).toBe(
            "Change 0: UpdateProperty of the ChargingPool 'DE*XXX*P1' ('name') needs a signature by a signing key of the ChargingStationOperator 'DE*XXX'!",
        );
        expect(owners([update('ChargingPool', 'de*gef*p1')])).toBe(
            "Change 0: the identification 'de*gef*p1' of the ChargingPool names no charging station operator!",
        );
    });

    it('of a party without signing keys by the roaming network operator in its place, by as many holders as its quorum needs', () => {
        // DE-GDF has no signing keys: the roaming network operator signs in its place (`SignerOf`).
        expect(
            owners([
                {
                    kind: 'UpdateProperty',
                    entityType: 'EVSEGroup',
                    entityId: 'DE*GDF*EG_FAV',
                    propertyName: 'chargingStationIds',
                    newValue: ['DE*GEF*S1'],
                },
            ]),
        ).toBe(
            "Change 0: UpdateProperty of the EVSEGroup 'DE*GDF*EG_FAV' ('chargingStationIds') needs signatures by signing keys of 2 holders of the roaming network operator 'OCC'!",
        );
    });
});
