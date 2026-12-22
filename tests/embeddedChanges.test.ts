import { describe, expect, it } from 'vitest';

import { rich } from './richNetwork.ts';

import { applyChangeSet, checkOwnership } from '../src/history/apply.ts';
import { Decimal } from '../src/json/decimal.ts';
import { ChangeSet, CHANGE_SET_CONTEXT, changeSetIdentification } from '../src/history/changeSet.ts';
import { etagToJSON } from '../src/etags.ts';
import { RoamingNetwork } from '../src/network/roamingNetwork.ts';
import type { JSONObject } from '../src/json/value.ts';

// Changes of the entities a party embeds (SPECIFICATION.md section 4, apply.ts): the charging tariff offers of charging
// station operators and e-mobility providers, the groups of e-mobility providers, the grid connection points of grid
// operators, the parking data of parking operators and the parking spaces of charging station operators. The after ETags
// are those WWCP_POI3 at 9634070 calculated for the same changes of the same version (`CreateChangeSet`): a change set is
// taken only where this library ends in the very same content.

const AT = '2026-11-05T10:00:00.000Z';
const before = RoamingNetwork.parse(rich());

/** A change set of the given changes at AT, unsigned, leading to the version of the given json and cbor ETags, else to the one before. */
function changeSetOf(changes: JSONObject[], after?: readonly [string, string]): ChangeSet {
    const beforeETags = before.changeSetETags().map(eTag => etagToJSON(eTag));
    const json: JSONObject = {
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

    json['@id'] = changeSetIdentification(json);

    return ChangeSet.parse(json);
}

/** The version the given changes lead to, as WWCP_POI3 calculated its ETags. */
const applied = (changes: JSONObject[], after: readonly [string, string]): RoamingNetwork =>
    applyChangeSet(before, changeSetOf(changes, after), { checkOwnership: false });

/** Why the given changes are refused, word for word, before their after ETags are looked at. */
function refusal(changes: JSONObject[]): string {
    try {
        applyChangeSet(before, changeSetOf(changes), { checkOwnership: false });
    } catch (e) {
        return e instanceof Error ? e.message : String(e);
    }
    return 'taken';
}

/** Who must sign the given changes: the refusal of them unsigned. */
function owners(changes: JSONObject[]): string {
    try {
        checkOwnership(before, changeSetOf(changes));
    } catch (e) {
        return e instanceof Error ? e.message : String(e);
    }
    return 'signed';
}

const update = (
    entityType: string,
    entityId: string,
    propertyName: string,
    newValue: JSONObject[keyof JSONObject],
    parent: JSONObject = {},
): JSONObject => ({ kind: 'UpdateProperty', entityType, entityId, propertyName, newValue, ...parent });

const removeProperty = (entityType: string, entityId: string, propertyName: string): JSONObject => ({
    kind: 'RemoveProperty',
    entityType,
    entityId,
    propertyName,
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

const remove = (entityType: string, entityId: string): JSONObject => ({ kind: 'Remove', entityType, entityId });

const offer = (id: string): JSONObject => ({
    '@id': id,
    name: { en: id },
    discount: { percent: 10 },
    EVSEGroupIds: ['DE*GEF*EG_DC'],
});

describe('Changes of charging tariff offers', () => {
    it('of an operator: added, changed and removed as WWCP_POI3 applies them', () => {
        expect(
            applied(
                [add('ChargingTariffOffer', 'offer-2', offer('offer-2'), 'ChargingStationOperator', 'DE*GEF')],
                [
                    '72aabe935cad7b5a3cc048cae26b3ca4d165e6c6092dacde4104a8eecb285086',
                    '7bead4f4debab4f789425c1a2ca756042ee95895edf561894489a321ce3e5569',
                ],
            ).id,
        ).toBe(before.id);

        applied(
            [update('ChargingTariffOffer', 'offer-1', 'discount', { percent: 20 })],
            [
                'e0a58d0c6fde5d5611d48e6ae5deef30a39f9f614607db3edcdb943161a26bbe',
                '9cb268316e128aeba8d9e44b45399bfa7c16fb42e0ce6735a9a245565bc4c4c0',
            ],
        );

        applied(
            [remove('ChargingTariffOffer', 'offer-1')],
            [
                '0d0fa0b319bbaea0a6d8058dc3c8c09a81a8e6de19e3befc154ba572d8ca02e1',
                '82ddad5d15b5aeb1725aa96d310f952fd30188f6b1a19e908b8017d27181cbe4',
            ],
        );

        // Added and changed by one change set: changed as added by the earlier change.
        applied(
            [
                add('ChargingTariffOffer', 'offer-2', offer('offer-2'), 'ChargingStationOperator', 'DE*GEF'),
                update('ChargingTariffOffer', 'offer-2', 'name', { en: 'Two' }),
            ],
            [
                'f3fa7848460008e6f244101f3ee03612d171b668c2fde1f87db012a99044e68f',
                '8d998338328db7f99b84ea3d4468e668e2bbd7bdf7784a3530caeec01795bd40',
            ],
        );
    });

    it('of a provider', () => {
        applied(
            [update('ChargingTariffOffer', 'gdf-offer', 'name', { en: 'Six off' })],
            [
                '66f389b6e45dbcb26cdf1ed70148b83af68f3a1c509fc067e6a830351323b2d9',
                '98a11eb69cb1e2df6f27a6aaa6b3d9347cba6890ebb8205584341306ebf036eb',
            ],
        );
    });

    it('refused in the words of WWCP_POI3', () => {
        expect(refusal([add('ChargingTariffOffer', 'OFFER-1', offer('OFFER-1'), 'ChargingStationOperator', 'DE*GEF')])).toBe(
            "Change 0: the charging tariff offer 'OFFER-1' already exists!",
        );
        expect(refusal([add('ChargingTariffOffer', 'offer-2', offer('offer-2'), 'ChargingStationOperator', 'DE*XXX')])).toBe(
            "Change 0: the charging tariff offer 'offer-2' to add needs its ChargingStationOperator, an existing one!",
        );
        expect(refusal([add('ChargingTariffOffer', 'offer-2', offer('offer-2'), 'GridOperator', 'DE*NET')])).toBe(
            "Change 0: the charging tariff offer 'offer-2' to add needs its ChargingStationOperator or EMobilityProvider, an existing one!",
        );
        expect(refusal([add('ChargingTariffOffer', 'offer-2', offer('offer-3'), 'ChargingStationOperator', 'DE*GEF')])).toBe(
            "Change 0: the charging tariff offer to add must be a JSON object with the identification 'offer-2'!",
        );
        expect(
            refusal([
                update(
                    'ChargingTariffOffer',
                    'offer-1',
                    'name',
                    { en: 'x' },
                    { parentEntityType: 'EMobilityProvider', parentEntityId: 'DE-GDF' },
                ),
            ]),
        ).toBe(
            "Change 0: the charging tariff offer 'offer-1' belongs to ChargingStationOperator 'DE*GEF', not to EMobilityProvider 'DE-GDF'!",
        );
        expect(refusal([update('ChargingTariffOffer', 'offer-1', 'created', AT)])).toBe(
            "Change 0: the property 'created' of a charging tariff offer can not be changed!",
        );
        expect(refusal([removeProperty('ChargingTariffOffer', 'offer-1', 'dataSource')])).toBe(
            "Change 0: the property 'dataSource' of the charging tariff offer 'offer-1' does not exist!",
        );
        expect(refusal([remove('ChargingTariffOffer', 'offer-9')])).toBe(
            "Change 0: the charging tariff offer 'offer-9' does not exist!",
        );

        // Two offers of an operator overlapping, as the operator refuses them.
        expect(
            refusal([
                add(
                    'ChargingTariffOffer',
                    'offer-2',
                    { ...offer('offer-2'), EVSEGroupIds: ['DE*GEF*EG_AC'] },
                    'ChargingStationOperator',
                    'DE*GEF',
                ),
            ]),
        ).toContain("The charging tariff offers 'offer-1' and 'offer-2' of the operator 'DE*GEF' overlap at the EVSE");
    });
});

describe('Changes of the groups of e-mobility providers', () => {
    it('added and removed as WWCP_POI3 applies them; a group of an operator otherwise', () => {
        applied(
            [
                add(
                    'EVSEGroup',
                    'DE*GDF*EG_NEW',
                    { '@id': 'DE*GDF*EG_NEW', name: { en: 'New' }, EVSEIds: ['DE*GEF*E2*1'] },
                    'EMobilityProvider',
                    'DE-GDF',
                ),
            ],
            [
                '03761d4727fa11c1b7325c4bba4b60eec73a221ee2ba23d607e9f7da3ced9e23',
                '1a48b8bbc3a21d6045472b547e193193b952fb8485670fabf7deaa0b5e0c78e6',
            ],
        );

        applied(
            [remove('ChargingTariffOffer', 'gdf-offer'), remove('EVSEGroup', 'DE*GDF*EG_FAV')],
            [
                'a22be812be021962761de33cbcd59949834e5073305adac5dc1b433100c54e3a',
                'abea2e90e7cd5a0570e51f49a8cc3e5f686a57df663007a25ae32c5f080bade8',
            ],
        );

        expect(refusal([update('EVSEGroup', 'DE*GDF*EG_FAV', 'chargingStationIds', ['DE*GEF*S1'])])).toBe(
            "Change 0: the property 'chargingStationIds' of an EVSE group can not be changed!",
        );
        expect(
            refusal([
                add('EVSEGroup', 'DE*GDF*EG_NEW', { '@id': 'DE*GDF*EG_NEW', name: { en: 'New' } }, 'EMobilityProvider', 'DE-XXX'),
            ]),
        ).toBe("Change 0: the EVSE group 'DE*GDF*EG_NEW' to add needs its EMobilityProvider, an existing one!");
    });
});

describe('The refusal of a property no change set changes', () => {
    // "a" or "an" as the description begins, as WWCP_POI 8b0580f says it (POIJSON.WithArticle).
    it('names what it belongs to with its article', () => {
        expect(refusal([update('EVSEGroup', 'DE*GEF*EG_AC', 'maxPower', 22000)])).toBe(
            "Change 0: the property 'maxPower' of an EVSE group can not be changed!",
        );
        expect(refusal([update('EVSETemplate', 'DE*GEF*ET_AC', 'created', AT)])).toBe(
            "Change 0: the property 'created' of an EVSE template can not be changed!",
        );
        expect(refusal([update('EVSE', 'DE*GEF*E1*1', 'created', AT)])).toBe(
            "Change 0: the property 'created' of an EVSE can not be changed!",
        );
        expect(refusal([update('ChargingPool', 'DE*GEF*P1', 'created', AT)])).toBe(
            "Change 0: the property 'created' of a charging pool can not be changed!",
        );
        expect(
            refusal([
                update('EnergyMeterModel', 'KDM-500', 'manufacturerId', 'ACME', {
                    parentEntityType: 'EnergyMeterManufacturer',
                    parentEntityId: 'KERNBERG',
                }),
            ]),
        ).toBe("Change 0: the property 'manufacturerId' of an energy meter model can not be changed!");
        expect(
            refusal([
                update('ChargingStationModel', 'GD-AC44', 'manufacturerId', 'ACME', {
                    parentEntityType: 'ChargingStationManufacturer',
                    parentEntityId: 'GraphDefined',
                }),
            ]),
        ).toBe("Change 0: the property 'manufacturerId' of a charging station model can not be changed!");
        expect(refusal([update('EnergyMeterTemplate', 'net-meter-template', 'created', AT)])).toBe(
            "Change 0: the property 'created' of an energy meter template can not be changed!",
        );
        expect(refusal([update('EnergyMeterGroup', 'net-meters', 'created', AT)])).toBe(
            "Change 0: the property 'created' of an energy meter group can not be changed!",
        );
    });

    // A group, a template, a tariff or a pool belongs to its operator, and is refused in the words of its siblings.
    it('and of what belongs to its operator, added below another parent', () => {
        expect(refusal([add('EVSEGroup', 'DE*GEF*EG9', { '@id': 'DE*GEF*EG9' }, 'ChargingPool', 'DE*GEF*P1')])).toBe(
            "Change 0: an EVSE group 'DE*GEF*EG9' belongs to ChargingStationOperator 'DE*GEF', not to ChargingPool 'DE*GEF*P1'!",
        );
        expect(refusal([add('ChargingPool', 'DE*GEF*P9', { '@id': 'DE*GEF*P9' }, 'ChargingStationOperator', 'DE*XXX')])).toBe(
            "Change 0: a charging pool 'DE*GEF*P9' belongs to ChargingStationOperator 'DE*GEF', not to ChargingStationOperator 'DE*XXX'!",
        );
    });
});

describe('Changes of grid connection points', () => {
    it('changed and added as WWCP_POI3 applies them, without timestamps, named by their identifications as read', () => {
        applied(
            [update('GridConnectionPoint', 'gcp-1', 'name', { en: 'Point one' })],
            [
                'dcb96eb8e4cc78f5b0d78980074b74ec79326e680a3455eb15b7461ae081a079',
                '88a2424dc97037425866a66d6574cf7758f52caeff51d0daa3d6884f7d657dee',
            ],
        );

        applied(
            [removeProperty('GridConnectionPoint', 'gcp-1', 'maintainedBy')],
            [
                '2c2250d90134b63c8984577665bd399aa4422004756486b7d124f0e322ca17b9',
                '1c62de38c698cf66a0b2a3155d4347a3ccee9abc9933b47d0865196e3e519bae',
            ],
        );

        applied(
            [add('GridConnectionPoint', ' gcp-2 ', { '@id': 'gcp-2', name: { en: 'Two' } }, 'GridOperator', 'DE*NET')],
            [
                '34655d066b6c8e5ba522888dc5f92105d239949acad31e0b8b8ef7219e992ada',
                '97ab4288ccf86c74ba508b746d8f1ed1835453b3d2f526163f7f3682ecbee899',
            ],
        );

        expect(refusal([add('GridConnectionPoint', 'GCP-1', { '@id': 'GCP-1' }, 'GridOperator', 'DE*NET')])).toBe(
            "Change 0: the grid connection point 'GCP-1' already exists, at the grid operator 'DE*NET'!",
        );
        expect(refusal([update('GridConnectionPoint', 'gcp-1', 'gridOperatorId', 'DE*NET')])).toBe(
            "Change 0: the property 'gridOperatorId' of a grid connection point can not be changed!",
        );
        expect(
            refusal([
                add(
                    'GridConnectionPoint',
                    'gcp-2',
                    { '@id': 'gcp-2', name: { en: 'Two' }, created: AT },
                    'GridOperator',
                    'DE*NET',
                ),
            ]),
        ).toBe("Change 0: 'gcp-2' has no timestamps: 'created' is not allowed!");
    });
});

describe('Changes of parking data', () => {
    it('of parking operators and the parking spaces of charging station operators, as WWCP_POI3 applies them', () => {
        applied(
            [add('ParkingGarage', 'garage-2', { '@id': 'garage-2', name: { en: 'Two' } }, 'ParkingOperator', 'DE*PRK')],
            [
                '2f97585f86529a1c24f67315664b455019406ad6ba590226f15674e17ba2ac96',
                'f72f2c20efa11092314f097501ce2f7341460c6188d158b91c027ab65b0820a4',
            ],
        );

        applied(
            [update('ParkingSensor', 'sensor-1', 'geoLocation', { lat: Decimal.parse('50.9'), lng: Decimal.parse('11.6') })],
            [
                'f5a1d179e987be9ae43f27b4563fb8d9ec012c4aa813008dd08f7faaba97866b',
                'd9cb93b1eeffc13189d91ad2462c0a625d4553f7f1c8f10d042f7904aa7a16ff',
            ],
        );

        applied(
            [remove('ParkingSpaceGroup', 'space-group-1')],
            [
                '2e911a6f24679f0d57a1b025b466a0f103b471ffd0ba7ff785b935a6b1a77cd2',
                '11e839f46b0eeac83f539f288b68f6a2c86b3a203f1ad16107d089f8f6a7a183',
            ],
        );

        applied(
            [add('ParkingSpace', 'gef-space-2', { '@id': 'gef-space-2' }, 'ChargingStationOperator', 'DE*GEF')],
            [
                '9174b7119e90472f796045dd48630f663380839c502d0f60a1eab7fb786e2e38',
                '1832446f7098647dd677fb55f02f170788fd9927b9dda1ecdd233dbc6c2a7de3',
            ],
        );

        // A parking product has no timestamps; its identification is compared with case.
        applied(
            [add('ParkingProduct', 'P2', { '@id': 'P2', minDuration: 0 }, 'ParkingOperator', 'DE*PRK')],
            [
                '5455113f90442d1b674019f6003b287380ca5144765e34926a786552ca262705',
                '9d9e6b522842034b8c7f9de120cc8611c5508bd21b2bf0594f035219be83e4e2',
            ],
        );

        expect(refusal([update('ParkingProduct', 'p1', 'minDuration', 60)])).toBe(
            "Change 0: the parking product 'p1' does not exist!",
        );
        expect(refusal([add('ParkingGarage', 'garage-2', { '@id': 'garage-2' }, 'ChargingStationOperator', 'DE*GEF')])).toBe(
            "Change 0: the parking garage 'garage-2' to add needs its ParkingOperator, an existing one!",
        );
        expect(refusal([add('ParkingSpace', 'space-2', { '@id': 'space-2' })])).toBe(
            "Change 0: the parking space 'space-2' to add needs its ParkingOperator or ChargingStationOperator, an existing one!",
        );
        expect(refusal([update('ParkingSpaceTemplate', 'space-template-1', 'apdsReference', 'x')])).toBe(
            "Change 0: the property 'apdsReference' of a parking space template can not be changed!",
        );
    });
});

describe('Who owns the entities a party embeds (4.1)', () => {
    it('the party embedding them, the usage of what they are', () => {
        expect(owners([update('ChargingTariffOffer', 'offer-1', 'name', { en: 'x' })])).toBe(
            "Change 0: UpdateProperty of the ChargingTariffOffer 'offer-1' ('name') needs a signature by a signing key of the ChargingStationOperator 'DE*GEF'!",
        );
        expect(owners([update('ChargingTariffOffer', 'gdf-offer', 'name', { en: 'x' })])).toBe(
            "Change 0: UpdateProperty of the ChargingTariffOffer 'gdf-offer' ('name') needs signatures by signing keys of 2 holders of the roaming network operator 'OCC'!",
        );
        expect(owners([update('EVSEGroup', 'DE*GDF*EG_FAV', 'name', { en: 'x' })])).toBe(
            "Change 0: UpdateProperty of the EVSEGroup 'DE*GDF*EG_FAV' ('name') needs signatures by signing keys of 2 holders of the roaming network operator 'OCC'!",
        );
        expect(owners([update('ParkingGarage', 'garage-1', 'name', { en: 'x' })])).toBe(
            "Change 0: UpdateProperty of the ParkingGarage 'garage-1' ('name') needs a signature by a signing key of the ParkingOperator 'DE*PRK'!",
        );
        expect(owners([update('ParkingSpace', 'gef-space-1', 'name', { en: 'x' })])).toBe(
            "Change 0: UpdateProperty of the ParkingSpace 'gef-space-1' ('name') needs a signature by a signing key of the ChargingStationOperator 'DE*GEF'!",
        );
        expect(owners([add('ChargingTariffOffer', 'offer-2', offer('offer-2'))])).toBe(
            "Change 0: adding the ChargingTariffOffer 'offer-2' needs its ChargingStationOperator or EMobilityProvider as its parent!",
        );
    });

    it('a grid connection point by its maintainer; its maintainer by it, its grid operator or the roaming network operator', () => {
        expect(owners([update('GridConnectionPoint', 'gcp-1', 'name', { en: 'x' })])).toBe(
            "Change 0: UpdateProperty of the GridConnectionPoint 'gcp-1' ('name') needs a signature by a signing key of the ChargingStationOperator 'DE*GEF'!",
        );

        expect(owners([removeProperty('GridConnectionPoint', 'gcp-1', 'maintainedBy')])).toBe(
            `Change 0: RemoveProperty of the GridConnectionPoint 'gcp-1' ('maintainedBy') needs signatures by signing keys of 2 holders of the roaming network operator '${before.operator?.id ?? ''}' or a signing key of the ChargingStationOperator 'DE*GEF' or identity keys of 2 holders of the roaming network operator '${before.operator?.id ?? ''}'!`,
        );

        expect(
            owners([
                add(
                    'GridConnectionPoint',
                    'gcp-2',
                    { '@id': 'gcp-2', maintainedBy: { entityType: 'ChargingStationOperator', entityId: 'DE*GEF' } },
                    'GridOperator',
                    'DE*NET',
                ),
            ]),
        ).toBe(
            "Change 0: Add of the GridConnectionPoint 'gcp-2' needs signatures by a signing key of the ChargingStationOperator 'DE*GEF' or signing keys of 2 holders of the roaming network operator 'OCC'!",
        );
    });
});
