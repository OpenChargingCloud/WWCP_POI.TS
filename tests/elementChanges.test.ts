import { describe, expect, it } from 'vitest';

import { rich } from './richNetwork.ts';

import { applyChangeSet, checkOwnership } from '../src/history/apply.ts';
import { ChangeSet, CHANGE_SET_CONTEXT, changeSetIdentification } from '../src/history/changeSet.ts';
import { etagToJSON } from '../src/etags.ts';
import { RoamingNetwork } from '../src/network/roamingNetwork.ts';
import type { JSONObject, JSONValue } from '../src/json/value.ts';

// Element changes (SPECIFICATION.md section 4, elements.ts): AddElement, RemoveElement, ReplaceElement,
// UpdateElementProperty and RemoveElementProperty address one element of a property of an entity by their element path,
// and amount to the change of that property. The after ETags are those WWCP_POI3 at 9634070 calculated for the same changes
// of the same version (`CreateChangeSet`): a change set is taken only where this library ends in the very same content.

const AT = '2026-11-05T10:00:00.000Z';
const QA = RoamingNetwork.parse(rich());

const C1 = { '@id': '1', format: 'CABLE', type: 'IEC_62196_T2_COMBO' };
const C2 = { '@id': '2', format: 'CABLE', type: 'IEC_62196_T2_COMBO' };
const C3 = { '@id': '3', format: 'CABLE', type: 'IEC_62196_T2_COMBO' };

/** QA, the EVSE DE*GEF*E1*1 with the connectors 1 and 3. */
const withConnectors = RoamingNetwork.parse(
    rich(({ evse }) => {
        evse['chargingConnectors'] = [{ ...C1 }, { ...C3 }];
    }),
);

/** A change set of the given changes at AT, unsigned, leading to the version of the given json and cbor ETags, else to the one before. */
function changeSetOf(before: RoamingNetwork, changes: JSONObject[], after?: readonly [string, string]): ChangeSet {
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
const applied = (changes: JSONObject[], after: readonly [string, string], before = QA): RoamingNetwork =>
    applyChangeSet(before, changeSetOf(before, changes, after), { checkOwnership: false });

/** Why the given changes are refused, word for word, before their after ETags are looked at. */
function refusal(changes: JSONObject[], before = QA): string {
    try {
        applyChangeSet(before, changeSetOf(before, changes), { checkOwnership: false });
    } catch (e) {
        return e instanceof Error ? e.message : String(e);
    }
    return 'taken';
}

/** Who must sign the given changes: the refusal of them unsigned. */
function owners(changes: JSONObject[]): string {
    try {
        checkOwnership(QA, changeSetOf(QA, changes));
    } catch (e) {
        return e instanceof Error ? e.message : String(e);
    }
    return 'signed';
}

const seg = (propertyName: string, elementId?: string): JSONObject =>
    elementId === undefined ? { propertyName } : { propertyName, elementId };

const element = (
    kind: string,
    entityType: string,
    entityId: string,
    elementPath: JSONValue,
    more: JSONObject = {},
): JSONObject => ({ kind, entityType, entityId, elementPath, ...more });

const evse = (kind: string, elementPath: JSONValue, more: JSONObject = {}): JSONObject =>
    element(kind, 'EVSE', 'DE*GEF*E1*1', elementPath, more);

describe('Element changes of an array of identified objects', () => {
    it('add, remove, replace and change an element as WWCP_POI3 does', () => {
        // The first element makes the array; another one goes where the ordinal order of the identifications puts it.
        applied(
            [evse('AddElement', [seg('chargingConnectors', '1')], { newValue: C1 })],
            [
                'b00a91c52dfb517d2345242da43903a0894145149b394a60ad731e9e719df648',
                'd3ac46e5f3eaed98e6859ec55ccb2937705c3ca1f19e5bd7ad446b5d5dbe1048',
            ],
        );

        applied(
            [evse('AddElement', [seg('chargingConnectors', '2')], { newValue: C2 })],
            [
                'c24b4fc770989bc16fad92803d58b0b379902703f19675340301737cffca4812',
                '9599d49c3bd58a94ab9b28b28fb7dfc3ab3d524865fb6024db2a9ece9644bf61',
            ],
            withConnectors,
        );

        // Removed, also by the old value it names.
        for (const oldValue of [{}, { oldValue: C1 }] as JSONObject[])
            applied(
                [evse('RemoveElement', [seg('chargingConnectors', '1')], oldValue)],
                [
                    'e1d5b8e75d6a30a6d0f99b78a93c0c2634938b75f41a5a6eb08261a59f9e4201',
                    '95aa6c5e18e213873b5dad7851c3b3c5e4c87d2e20c0dba15ed7ecc2e14ae118',
                ],
                withConnectors,
            );

        applied(
            [evse('ReplaceElement', [seg('chargingConnectors', '1')], { newValue: { ...C1, format: 'SOCKET' } })],
            [
                'b2df6b7aefe95ee2a7e04bb9fe2a5460c068674ca3a7e696d713041ee3dabe97',
                '38408c18138adcabacc17f0d90f8859552722182820b93147b5ac6c69de84104',
            ],
            withConnectors,
        );

        for (const oldValue of [{}, { oldValue: 'CABLE' }] as JSONObject[])
            applied(
                [
                    evse('UpdateElementProperty', [seg('chargingConnectors', '3')], {
                        propertyName: 'format',
                        newValue: 'SOCKET',
                        ...oldValue,
                    }),
                ],
                [
                    '7481f37a8c6d65a747803d7820a97e638196e0b45f89d56b4d08655cc10ec81f',
                    '52640d9cc756fd4e646caa693db7e82d556bab35ac79c45e4ee3ac1e5336b4e9',
                ],
                withConnectors,
            );

        // An old value of JSON null expects the property absent.
        applied(
            [
                evse('UpdateElementProperty', [seg('chargingConnectors', '3')], {
                    propertyName: 'maxPower',
                    oldValue: null,
                    newValue: 22000,
                }),
            ],
            [
                '155b2b0dc9bb1636ec9c07c751c3b49ad05ec7b01ee20472752a4522f2ca21b6',
                '1df811125951ddf1b76ee7272a63a68042c0b980a902492e2c35210aebb9c0d2',
            ],
            withConnectors,
        );

        applied(
            [evse('RemoveElementProperty', [seg('chargingConnectors', '3')], { propertyName: 'format' })],
            [
                '20cf69d93232ad0cbc5e2263003373da8a95b8077c45d0f4a78c1fa9f317f918',
                '7bdaac1ad37a5d0b4b8ed15d4dfe8c242d2c948e3192e897034268e68b50db46',
            ],
            withConnectors,
        );

        // Changes of one property one after the other, and of an entity an earlier change added.
        applied(
            [
                evse('AddElement', [seg('chargingConnectors', '2')], { newValue: C2 }),
                evse('UpdateElementProperty', [seg('chargingConnectors', '1')], { propertyName: 'format', newValue: 'SOCKET' }),
            ],
            [
                '7ebfe20169e7f4e12635a3973a91d2846cacbb0eed79318aa89c3c46fd14c0e9',
                '34d47522ef7b60188674853839bda5f20ad3447d909b6eb2e2e7063aa144ced9',
            ],
            RoamingNetwork.parse(
                rich(({ evse }) => {
                    evse['chargingConnectors'] = [{ ...C1 }];
                }),
            ),
        );

        applied(
            [
                {
                    kind: 'Add',
                    entityType: 'EVSE',
                    entityId: 'DE*GEF*E1*3',
                    newValue: { '@id': 'DE*GEF*E1*3', currentTypes: ['DC'], templateIds: ['DE*GEF*ET_DC'] },
                    parentEntityType: 'ChargingStation',
                    parentEntityId: 'DE*GEF*S1',
                },
                element('AddElement', 'EVSE', 'DE*GEF*E1*3', [seg('chargingConnectors', '2')], { newValue: C2 }),
            ],
            [
                'ed6d2f8bc04c0e78b6cc63f74408d9e32f6fbbfab8b0ef5470e98bb4cdae4727',
                'eba3cb5ee208b1f46e7130e87c7d17412c39ac1fc1d421db1585ad1487b6589d',
            ],
        );
    });

    it('refused in the words of WWCP_POI3', () => {
        const refused = (change: JSONObject): string => refusal([change], withConnectors);

        expect(refused(evse('AddElement', [seg('chargingConnectors', '1')], { newValue: C1 }))).toBe(
            "Change 0: AddElement of the EVSE 'DE*GEF*E1*1': 'chargingConnectors['1']' already exists!",
        );
        expect(refused(evse('AddElement', [seg('chargingConnectors', '2')], { newValue: C3 }))).toBe(
            "Change 0: AddElement of the EVSE 'DE*GEF*E1*1': The element to add to 'chargingConnectors' must have the identification '2'!",
        );
        expect(refused(evse('AddElement', [seg('chargingConnectors')], { newValue: C2 }))).toBe(
            "Change 0: AddElement of the EVSE 'DE*GEF*E1*1': 'chargingConnectors' is an array: its elements are addressed by their identifications!",
        );
        expect(refused(evse('RemoveElement', [seg('chargingConnectors', '2')]))).toBe(
            "Change 0: RemoveElement of the EVSE 'DE*GEF*E1*1': 'chargingConnectors['2']' does not exist!",
        );
        expect(refused(evse('ReplaceElement', [seg('chargingConnectors', '1')], { newValue: C2 }))).toBe(
            "Change 0: ReplaceElement of the EVSE 'DE*GEF*E1*1': 'chargingConnectors['1']' must keep its identification: another element is removed and added!",
        );
        expect(
            refused(evse('UpdateElementProperty', [seg('chargingConnectors', '3')], { propertyName: '@id', newValue: '4' })),
        ).toBe(
            "Change 0: UpdateElementProperty of the EVSE 'DE*GEF*E1*1': The identification of 'chargingConnectors['3']' can not be changed: another element is removed and added!",
        );
        expect(refused(evse('RemoveElementProperty', [seg('chargingConnectors', '3')], { propertyName: 'maxPower' }))).toBe(
            "Change 0: RemoveElementProperty of the EVSE 'DE*GEF*E1*1': 'chargingConnectors['3'].maxPower' does not exist!",
        );
        expect(refused(element('AddElement', 'EVSE', 'DE*GEF*E9*1', [seg('chargingConnectors', '1')], { newValue: C1 }))).toBe(
            "Change 0: the EVSE 'DE*GEF*E9*1' does not exist!",
        );

        // The old value compared with the element, or the property of the element, the change addresses, which is named.
        expect(refused(evse('RemoveElement', [seg('chargingConnectors', '1')], { oldValue: C3 }))).toBe(
            `Change 0: 'chargingConnectors['1']' of the EVSE 'DE*GEF*E1*1' is no longer the expected old value, but '{"@id":"1","format":"CABLE","type":"IEC_62196_T2_COMBO"}'!`,
        );
        expect(
            refused(
                evse('UpdateElementProperty', [seg('chargingConnectors', '3')], {
                    propertyName: 'format',
                    oldValue: 'SOCKET',
                    newValue: 'SOCKET',
                }),
            ),
        ).toBe(
            `Change 0: 'chargingConnectors['3'].format' of the EVSE 'DE*GEF*E1*1' is no longer the expected old value, but '"CABLE"'!`,
        );
        expect(
            refused(
                evse('UpdateElementProperty', [seg('chargingConnectors', '3')], {
                    propertyName: 'maxPower',
                    oldValue: 5,
                    newValue: 22000,
                }),
            ),
        ).toBe(
            "Change 0: 'chargingConnectors['3'].maxPower' of the EVSE 'DE*GEF*E1*1' is no longer the expected old value, but 'absent'!",
        );

        // Its new value as the content holds it, and the entity read again.
        expect(
            refused(evse('UpdateElementProperty', [seg('chargingConnectors', '3')], { propertyName: 'colour', newValue: 'red' })),
        ).toBe(
            `Change 0: 'chargingConnectors['3'].colour' of the EVSE 'DE*GEF*E1*1' is given as '"red"', which the content does not hold at all!`,
        );
        expect(
            refused(evse('UpdateElementProperty', [seg('chargingConnectors', '3')], { propertyName: 'format', newValue: 'BAG' })),
        ).toBe("Change 0: Invalid charging connector format 'BAG'!");
    });
});

describe('Element changes of one identified object, of values and of arrays of identifications', () => {
    it('as WWCP_POI3 applies them', () => {
        // The energy meter of an EVSE: by its property, also naming its identification, and deeper.
        for (const path of [[seg('energyMeter')], [seg('energyMeter', 'DE*GEF*M1*1')]])
            applied(
                [evse('UpdateElementProperty', path, { propertyName: 'serialNumber', newValue: 'DCM-2026-001-9' })],
                [
                    '6061401f4b51d1cd57ed13887f3fec898f81845be26ef64151a63af55e675957',
                    '89e5063189625f3218e83e9b41c84f3e501db3e0ec3940bc59bf3158e61c591c',
                ],
            );

        applied(
            [evse('RemoveElement', [seg('energyMeter')])],
            [
                '72bb1aa76d78b16fb90222b3a48fa2b734f362e433e662b13d42557cfc0d452d',
                'feaade32c8b1eb9b79b07989fedb14a55d40ce537c4ea12673803bfb0b6f1572',
            ],
        );
        applied(
            [
                evse('RemoveElement', [
                    seg('energyMeter'),
                    seg('publicKeys', '06f65dbaca9719f66e703a95b092b1624e0f7025fcd7898de2f8f14ed92b775d'),
                ]),
            ],
            [
                '5ccc0a50f2394d402ed97b911fc54050aec81a1603a3db0f796342189acad6b9',
                '06856133771e804d634fd5b533ce4bfae07c9a5e36004d0706619c10936621ff',
            ],
        );
        applied(
            [evse('AddElement', [seg('energyMeter'), seg('templateIds', 'DE*GEF*EMT_AC')], { newValue: 'DE*GEF*EMT_AC' })],
            [
                '2b85f8903b772e10292d53f0de0fce47d96c10e4783319e7c1f1cb6b7f27d157',
                '8e262d7a5ba39dbd52b2a0db0e46de2e012395254fc4e24f1fd3e9ac7dbad77f',
            ],
        );

        // The value of a property, its JSON-LD context named or not.
        for (const path of [
            [seg('maxPower')],
            [
                {
                    '@context': 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/elementPathSegment/v1',
                    propertyName: 'maxPower',
                },
            ],
        ])
            applied(
                [evse('RemoveElement', path)],
                [
                    '9236bdb1fdda59b563232a6a3feabe70a4c1f01fe989dba4e9865612acd08964',
                    '315d4910622e96d08465a489fb9a7b31e7466058022075fa6ec071f8d73eb368',
                ],
            );
        applied(
            [evse('AddElement', [seg('physicalReference')], { newValue: 'Left' })],
            [
                '243d70e084469cce928a5d6831dbe417a118549f9f72ae2296b8af1017c1b592',
                'fe77fcf366da115b819f99fbf1a0713b3ae8234ace3a6e1b51f11c58c9147c30',
            ],
        );

        // Members of a group, compared as their type compares them, in the ordinal order of the identifications.
        applied(
            [element('AddElement', 'EVSEGroup', 'DE*GEF*EG_AC', [seg('EVSEIds', 'DE*GEF*E1*1')], { newValue: 'DE*GEF*E1*1' })],
            [
                'bb9e7871bc71aa6bbae2a856e023a2cdc725091aac529ea9c1c2b8180d8271ed',
                '99d8f1c03896142ea631e80e7eee1b27ee3f0462e49de8f6b8462b765ce57ad9',
            ],
        );
        applied(
            [element('AddElement', 'EVSEGroup', 'DE*GEF*EG_AC', [seg('EVSEIds', 'DE*GEF*E5*1')], { newValue: 'DE*GEF*E5*1' })],
            [
                '768d57ddd8ac4411feae522ab81263784f253141eaea76bfb64e7432d20ac81e',
                'b13ec7ddeca66edffd327b98c7a154b7295a18452abd7bc703358f9b3734dea4',
            ],
        );
        for (const id of ['DE*GEF*E2*1', 'DEGEFE21'])
            applied(
                [element('RemoveElement', 'EVSEGroup', 'DE*GEF*EG_AC', [seg('EVSEIds', id)])],
                [
                    'd9d7f0fb338c503fd3dc9f91a0fbdfe7365163f8a19bee05770883897ad24fbf',
                    'faddd90715fcf841b3a9611b759aa686cc31aa868b0eeafb613cb0dc7fa7376b',
                ],
            );

        // The last element removed, the array is.
        applied(
            [element('RemoveElement', 'ChargingPoolGroup', 'DE*GEF*PG_ALL', [seg('chargingPoolIds', 'DE*GEF*P1')])],
            [
                'dab5c2dfbe7cea8a34f4e89884051e1e6352c2e325556bdc68817f84982aefef',
                'c1e906cb67b5353553bf2d9408c8b23bbfff4a1184e391a1e693bd4c6e25e392',
            ],
        );

        // Templates, whose order is content: at the end.
        applied(
            [
                element('AddElement', 'ChargingStation', 'DE*GEF*S1', [seg('templateIds', 'DE*GEF*ST_AC')], {
                    newValue: 'DE*GEF*ST_AC',
                }),
            ],
            [
                '1048d886e540385464bfa2d1df0a723eaf482ef4258e05de2bb291923efbf50f',
                'd6bcd6aa3c571f20e0b378fcf477bebb18838b7ecbdb2ac9ce339b7764abd081',
            ],
        );

        applied(
            [
                element('UpdateElementProperty', 'ChargingPool', 'DE*GEF*P1', [seg('name')], {
                    propertyName: 'de',
                    newValue: 'Jena Paradies',
                }),
            ],
            [
                '288c84cb64523ac7d1d0f20881a6bc17273d2add820401d78b877a81a84c0ef9',
                'e8f4031bb0d1fb812465210e8e7c53131d9504bdb7ea4dddf8ed3ce49e94cc6a',
            ],
        );
        applied(
            [
                element('AddElement', 'ChargingPool', 'DE*GEF*P1', [seg('brands', 'P-Brand')], {
                    newValue: { '@id': 'P-Brand', name: { en: 'P' } },
                }),
            ],
            [
                'dc9f6bbedca76145cd5f80251ad6b4d8e1532a9522da61f75bf80d3ef8f99293',
                '8c9033ef370b37c4cdd44ebf1a41deaa8063c8ae59812d8eaa0d43ec4a2139f8',
            ],
        );
    });

    it('refused in the words of WWCP_POI3', () => {
        expect(
            refusal([
                evse('UpdateElementProperty', [seg('energyMeter', 'de*gef*m1*1')], {
                    propertyName: 'serialNumber',
                    newValue: 'X',
                }),
            ]),
        ).toBe(
            "Change 0: UpdateElementProperty of the EVSE 'DE*GEF*E1*1': 'energyMeter['de*gef*m1*1']' does not exist: the value of 'energyMeter' is not 'de*gef*m1*1'!",
        );
        expect(
            refusal([evse('ReplaceElement', [seg('energyMeter')], { newValue: { '@id': 'DE*GEF*M9*9', serialNumber: 'X' } })]),
        ).toBe(
            "Change 0: ReplaceElement of the EVSE 'DE*GEF*E1*1': 'energyMeter' must keep its identification 'DE*GEF*M1*1': another one is removed and added!",
        );
        expect(refusal([evse('RemoveElement', [seg('energyMeter'), seg('publicKeys', 'ffff')])])).toBe(
            "Change 0: RemoveElement of the EVSE 'DE*GEF*E1*1': 'energyMeter.publicKeys['ffff']' does not exist!",
        );
        expect(refusal([evse('AddElement', [seg('maxPower')], { newValue: 22000 })])).toBe(
            "Change 0: AddElement of the EVSE 'DE*GEF*E1*1': 'maxPower' already exists!",
        );
        expect(refusal([evse('RemoveElement', [seg('maxPower', 'x')])])).toBe(
            "Change 0: RemoveElement of the EVSE 'DE*GEF*E1*1': 'maxPower['x']' does not exist: the value of 'maxPower' is not 'x'!",
        );
        expect(refusal([evse('UpdateElementProperty', [seg('maxPower'), seg('x')], { propertyName: 'y', newValue: 1 })])).toBe(
            "Change 0: UpdateElementProperty of the EVSE 'DE*GEF*E1*1': 'maxPower' is no JSON object!",
        );
        expect(refusal([evse('UpdateElementProperty', [seg('templateIds')], { propertyName: 'y', newValue: 1 })])).toBe(
            "Change 0: UpdateElementProperty of the EVSE 'DE*GEF*E1*1': 'templateIds' is an array: its elements are addressed by their identifications!",
        );
        expect(
            refusal([
                element('AddElement', 'EVSEGroup', 'DE*GEF*EG_AC', [seg('EVSEIds', 'DE*GEF*E1*1')], { newValue: 'DE*GEF*E1*2' }),
            ]),
        ).toBe(
            "Change 0: AddElement of the EVSE group 'DE*GEF*EG_AC': The element to add to 'EVSEIds' must have the identification 'DE*GEF*E1*1'!",
        );
        expect(
            refusal([
                element('UpdateElementProperty', 'ChargingTariff', 'DE*GEF*T_AC', [seg('elements', '0')], {
                    propertyName: 'x',
                    newValue: 1,
                }),
            ]),
        ).toBe(
            "Change 0: UpdateElementProperty of the charging tariff 'DE*GEF*T_AC': The elements of 'elements' have no identifications of their own: it is changed as a whole!",
        );
        expect(
            refusal([
                element('AddElement', 'EnergyMeterTemplate', 'DE*GEF*EMT_AC', [seg('signatureMethods', 'ocmf')], {
                    newValue: 'ocmf',
                }),
            ]),
        ).toBe("Change 0: AddElement of the energy meter template 'DE*GEF*EMT_AC': 'signatureMethods['ocmf']' already exists!");

        // What a change set can not change, also element by element: the children, identification and timestamps of an entity.
        expect(
            refusal([
                element('AddElement', 'ChargingPool', 'DE*GEF*P1', [seg('chargingStations', 'DE*GEF*S9')], {
                    newValue: { '@id': 'DE*GEF*S9' },
                }),
            ]),
        ).toBe("Change 0: the property 'chargingStations' of a charging pool can not be changed!");
        expect(refusal([element('ReplaceElement', 'ChargingPool', 'DE*GEF*P1', [seg('created')], { newValue: AT })])).toBe(
            "Change 0: the property 'created' of a charging pool can not be changed!",
        );
        expect(
            refusal([element('RemoveElement', 'ChargingStationOperator', 'DE*GEF', [seg('chargingPools', 'DE*GEF*P4')])]),
        ).toBe("Change 0: the property 'chargingPools' of a charging station operator can not be changed!");
    });
});

describe('Element changes of parties, the roaming network and the entities parties embed', () => {
    it('as WWCP_POI3 applies them', () => {
        applied(
            [
                element('UpdateElementProperty', 'ChargingStationOperator', 'DE*GEF', [seg('brands', 'gef-brand')], {
                    propertyName: 'name',
                    newValue: { en: 'GEF!' },
                }),
            ],
            [
                '414e3b932278b28fc881bfedf0cd3abdd4b995cd3ac851da902ca356331e046e',
                '327f8abd6895002de56f020b79fa472255f1e0ba905e5c01d520c8ccf20f242e',
            ],
        );
        applied(
            [element('AddElement', 'ConformityAssessmentBody', 'PTB', [seg('notifiedFor', 'CRA')], { newValue: 'CRA' })],
            [
                '5a93e5863db7bb9ce3dc5064408dd2063d3c7aef25b54564335fcd22401f1276',
                '3b2cc49bd81c989c5e5ab0b5942d0bf19c5b9a0fca4f493c9e2afcc6db363e14',
            ],
        );
        applied(
            [
                element('AddElement', 'ChargingStationModel', 'GD-DC300', [seg('firmwareVersions', '2.6.0')], {
                    newValue: '2.6.0',
                    parentEntityType: 'ChargingStationManufacturer',
                    parentEntityId: 'GraphDefined',
                }),
            ],
            [
                '184625ee8b16ff1ae196c36cd7a706a6e3554273c94982ab7729964c90db7dc3',
                'df677c7778bf905383eb84cdaae6c6b9d96dc9d1e6c69cd418717814f676e437',
            ],
        );
        applied(
            [
                element('UpdateElementProperty', 'RoamingNetwork', QA.id, [seg('name')], {
                    propertyName: 'de',
                    newValue: 'Qualitätssicherung',
                }),
            ],
            [
                'a9eb9240eb168578890b90d6576f64ecab1f63b2375ef4f1dc26803fa6b77e4c',
                '039148c35ec9ca034508eb6afab7380255d54bbba7d50cbe671750e159a7e309',
            ],
        );
        applied(
            [
                element('UpdateElementProperty', 'RoamingNetworkOperator', QA.operator?.id ?? '', [seg('name')], {
                    propertyName: 'de',
                    newValue: 'OCC',
                }),
            ],
            [
                '5d345db410ba2df62b25acc304d49711d1d7476e56b3141d2439753c5ed9f8c9',
                '8b14046a80da02ebed052254d473e9e6130a9497e860be564f1060311b4ba4b8',
            ],
        );

        applied(
            [
                element('UpdateElementProperty', 'ChargingTariffOffer', 'offer-1', [seg('discount')], {
                    propertyName: 'percent',
                    newValue: 20,
                }),
            ],
            [
                '5940a3529c57f6db5b7cb92528a544149bbb2324c482f5bce20b0d6f942ac184',
                'd8a3ed3cc350de5b6f115d5995e4fa90e5507f2621ad830362e4d73138f0be63',
            ],
        );
        applied(
            [element('AddElement', 'EVSEGroup', 'DE*GDF*EG_FAV', [seg('EVSEIds', 'DE*GEF*E2*1')], { newValue: 'DE*GEF*E2*1' })],
            [
                '482ec9b882650143323a3597f162bd9075dcd214fa5f3e42b46d506227f1a86f',
                '513188c6cb623a7a48abc19fa92e87950d3db61f077ae0c35bbb9ec703f8b85c',
            ],
        );
        applied(
            [
                element('UpdateElementProperty', 'GridConnectionPoint', 'gcp-1', [seg('energyMeter')], {
                    propertyName: 'serialNumber',
                    newValue: 'GCP-1',
                }),
            ],
            [
                '9d2e386f61e21ec3d4600ee14e3f68dcf63afc3ce612d0213ca8bd7d3b41505d',
                '1f89d1f414dc949f51adf5cb1b3f1bfa0dd9f4b33ba94e9e814f2f3a43b8de00',
            ],
        );
        applied(
            [element('RemoveElement', 'EnergyMeterGroup', 'net-meters', [seg('energyMeterIds', 'GCP-METER-1')])],
            [
                '8369867917b4930bc8895be65e70a1af2a47bd35498ac8598bf3ccbdbb3b2a33',
                'a8ca8f729f5d25ca56a07734cafbe68e0165e88df3f01fd2e42617f8d0c1e47b',
            ],
        );
        applied(
            [element('RemoveElement', 'ParkingSpace', 'space-1', [seg('parkingSensorIds', 'SENSOR-1')])],
            [
                'a32a2ba0eb6d550dc4e35f5e19f00d94f067d95685f31f2fa5f36117b9192d1a',
                '63a209bd1fbab6a9a01f0efc8f995aaefec5b5b44eb95ade9ae5421d3d9b3705',
            ],
        );
    });

    it('keys and tree hash algorithms changed as a whole, refused in the words of WWCP_POI3', () => {
        expect(
            refusal([
                element('RemoveElement', 'ChargingStationOperator', 'DE*GEF', [
                    seg('signingKeys', '9d16be4c2216be68999ac0224b121671bebf107063f880d9eac4a5e50904ce01'),
                ]),
            ]),
        ).toBe(
            "Change 0: the signingKeys of the charging station operator 'DE*GEF' are changed as a whole, not element by element!",
        );
        expect(
            refusal([
                element('AddElement', 'RoamingNetwork', QA.id, [seg('treeHashAlgorithms', 'SHA-512')], { newValue: 'SHA-512' }),
            ]),
        ).toBe(
            `Change 0: the treeHashAlgorithms of the roaming network '${QA.id}' are changed as a whole, not element by element!`,
        );
        expect(refusal([element('RemoveElement', 'RoamingNetwork', QA.id, [seg('chargingStationOperators', 'DE*GEF')])])).toBe(
            `Change 0: RemoveElement of the roaming network '${QA.id}': 'chargingStationOperators['DE*GEF']' does not exist!`,
        );
        expect(
            refusal([
                element('RemoveElement', 'RoamingNetworkOperator', QA.operator?.id ?? '', [seg('signingKeyCertificates', 'x')]),
            ]),
        ).toBe(
            `Change 0: RemoveElement of the roaming network operator '${QA.operator?.id ?? ''}': The elements of 'signingKeyCertificates' have no identifications of their own: it is changed as a whole!`,
        );
        expect(
            refusal([
                element('UpdateElementProperty', 'ChargingStationOperator', 'DE*XXX', [seg('name')], {
                    propertyName: 'de',
                    newValue: 'X',
                }),
            ]),
        ).toBe("Change 0: the charging station operator 'DE*XXX' does not exist!");
    });

    it('owned as the change of the property their path starts with', () => {
        expect(owners([evse('AddElement', [seg('chargingConnectors', '1')], { newValue: C1 })])).toBe(
            "Change 0: AddElement of the EVSE 'DE*GEF*E1*1' ('chargingConnectors') needs a signature by a signing key of the ChargingStationOperator 'DE*GEF'!",
        );
        expect(
            owners([
                element('UpdateElementProperty', 'ChargingStationOperator', 'DE*GEF', [seg('brands', 'GEF-Brand')], {
                    propertyName: 'name',
                    newValue: { en: 'x' },
                }),
            ]),
        ).toBe(
            "Change 0: UpdateElementProperty of the ChargingStationOperator 'DE*GEF' ('brands') needs a signature by a signing key of the ChargingStationOperator 'DE*GEF'!",
        );

        // The legislations a body is notified for are the roaming network operator's, its keys the party's identity keys'.
        expect(
            owners([
                element('UpdateElementProperty', 'ConformityAssessmentBody', 'PTB', [seg('notifiedFor', 'MID')], {
                    propertyName: 'x',
                    newValue: 1,
                }),
            ]),
        ).toBe(
            `Change 0: UpdateElementProperty of the ConformityAssessmentBody 'PTB' ('notifiedFor') needs signatures by signing keys of 2 holders of the roaming network operator '${QA.operator?.id ?? ''}'!`,
        );
        expect(
            owners([
                element('UpdateElementProperty', 'ChargingStationOperator', 'DE*GEF', [seg('identityKeys', 'x')], {
                    propertyName: 'name',
                    newValue: { en: 'x' },
                }),
            ]),
        ).toBe(
            `Change 0: UpdateElementProperty of the ChargingStationOperator 'DE*GEF' ('identityKeys') needs signatures by an identity key of the ChargingStationOperator 'DE*GEF' or identity keys of 2 holders of the roaming network operator '${QA.operator?.id ?? ''}'!`,
        );

        // The maintainer of a grid connection point, by it, its grid operator or the roaming network operator.
        expect(
            owners([
                element('UpdateElementProperty', 'GridConnectionPoint', 'gcp-1', [seg('maintainedBy')], {
                    propertyName: 'entityId',
                    newValue: 'DE*NET',
                }),
            ]),
        ).toBe(
            `Change 0: UpdateElementProperty of the GridConnectionPoint 'gcp-1' ('maintainedBy') needs signatures by signing keys of 2 holders of the roaming network operator '${QA.operator?.id ?? ''}' or a signing key of the ChargingStationOperator 'DE*GEF' or identity keys of 2 holders of the roaming network operator '${QA.operator?.id ?? ''}'!`,
        );
    });
});

describe('Element changes WWCP_POI3 does not make', () => {
    it('refused when read', () => {
        const read = (change: JSONObject): string => {
            try {
                changeSetOf(QA, [change]);
            } catch (e) {
                return e instanceof Error ? e.message : String(e);
            }
            return 'read';
        };

        expect(read({ kind: 'AddElement', entityType: 'EVSE', entityId: 'DE*GEF*E1*1', newValue: C1 })).toBe(
            'Change 0: AddElement requires a nonempty element path!',
        );
        expect(read(evse('AddElement', [], { newValue: C1 }))).toBe('Change 0: AddElement requires a nonempty element path!');
        expect(
            read({
                kind: 'UpdateProperty',
                entityType: 'EVSE',
                entityId: 'DE*GEF*E1*1',
                propertyName: 'maxPower',
                newValue: 1,
                elementPath: [seg('maxPower')],
            }),
        ).toBe('Change 0: only element changes may contain an element path!');
        expect(read(evse('AddElement', [seg('chargingConnectors', '1')], { newValue: C1, oldValue: null }))).toBe(
            'Change 0: AddElement requires a new value and no old value or property name!',
        );
        expect(read(evse('RemoveElement', [seg('maxPower')], { newValue: 1 }))).toBe(
            'Change 0: RemoveElement must not contain a new value or property name!',
        );
        expect(read(evse('ReplaceElement', [seg('maxPower')]))).toBe(
            'Change 0: ReplaceElement requires a new value and no property name!',
        );
        expect(read(evse('ReplaceElement', [seg('maxPower')], { newValue: null }))).toBe(
            'Change 0: a new JSON value must not be null; a property is cleared by RemoveProperty!',
        );
        expect(read(evse('UpdateElementProperty', [seg('energyMeter')], { newValue: 1 }))).toBe(
            'Change 0: UpdateElementProperty requires a property name and a new value!',
        );
        expect(read(evse('RemoveElementProperty', [seg('energyMeter')]))).toBe(
            'Change 0: property removal requires a property name and no new value!',
        );
        expect(read(evse('RemoveElement', [seg(' ')]))).toBe(
            'Change 0: invalid element path segment: a schema property name is required!',
        );
        expect(read(evse('RemoveElement', [seg('maxPower', ' ')]))).toBe(
            'Change 0: invalid element path segment: an element identifier must not be empty!',
        );
        expect(read(evse('RemoveElement', [{ '@context': 'x', propertyName: 'maxPower' }]))).toBe(
            "Change 0: invalid element path segment: the JSON-LD context of the element path segment must be 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/elementPathSegment/v1'!",
        );
        expect(read(evse('RemoveElement', ['maxPower']))).toBe('Change 0: an element path segment must be a JSON object!');
        expect(read(evse('RemoveElement', { propertyName: 'maxPower' }))).toBe(
            'Change 0: the element path must be a JSON array!',
        );
    });
});
