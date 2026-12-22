import { expect, test } from 'vitest';

import { RoamingNetwork } from '../src/network/roamingNetwork.ts';
import type { JSONObject } from '../src/json/value.ts';
import { defined } from './helpers.ts';
import { firstOf, refusal, rich } from './richNetwork.ts';

const base = 'DE*GEF*TT_BASE';
const alternative = 'DE*GEF*TT_OTHER';

function inherited(ids: string[], own: JSONObject = {}): JSONObject {
    return rich(({ gef }) => {
        const tariffs = gef['chargingTariffs'] as JSONObject[];
        const tariff = defined(tariffs[0]);
        const other = defined(tariffs[1]);
        const template = firstOf(gef, 'chargingTariffTemplates');
        template['elements'] = defined(tariff['elements']);
        gef['chargingTariffTemplates'] = [
            template,
            { ...template, '@id': alternative, currency: 'USD', elements: defined(other['elements']) },
        ];
        delete tariff['currency'];
        delete tariff['elements'];
        Object.assign(tariff, { templateIds: ids }, own);
    });
}

const tariffOf = (content: JSONObject): JSONObject => firstOf(firstOf(content, 'chargingStationOperators'), 'chargingTariffs');

test('preserves tariff template order in content and rejects repeated or missing references', () => {
    const forward = RoamingNetwork.parse(inherited([base, alternative]));
    const reverse = RoamingNetwork.parse(inherited([alternative, base]));
    expect(tariffOf(reverse.content)['templateIds']).toEqual([alternative, base]);
    expect(tariffOf(reverse.effectiveContent)).toMatchObject({ templateIds: [alternative, base], currency: 'USD' });
    expect(tariffOf(forward.effectiveContent)['currency']).toBe('EUR');
    expect(reverse.effectiveTreeETag('sha256')).not.toEqual(forward.effectiveTreeETag('sha256'));
    for (const id of [base, 'DE*GEF*TT_base']) expect(refusal(inherited([base, id]))).toMatch(/twice|more than once/u);
    const removed = inherited([base, alternative]);
    (firstOf(removed, 'chargingStationOperators')['chargingTariffTemplates'] as JSONObject[]).pop();
    expect(refusal(removed)).toMatch(/TT_OTHER.*unknown|unknown.*TT_OTHER/u);
});

test('inherits complete tariff elements as a unit and requires both elements and currency after resolution', () => {
    const own = tariffOf(rich());
    const selected = inherited([alternative, base], { currency: 'CHF', minPrice: { excludingVAT: 2 } });
    firstOf(firstOf(selected, 'chargingStationOperators'), 'chargingTariffTemplates')['maxPrice'] = { excludingVAT: 2 };
    const tariffs = firstOf(selected, 'chargingStationOperators')['chargingTariffs'] as JSONObject[];
    const effective = tariffOf(RoamingNetwork.parse(selected).effectiveContent);
    expect(effective['currency']).toBe('CHF');
    expect(effective['minPrice']).toEqual({ excludingVAT: 2 });
    expect(effective['maxPrice']).toEqual(effective['minPrice']);
    expect(effective['elements']).toEqual(defined(tariffs[1])['elements']);
    expect(effective['elements']).not.toEqual(defined(own['elements']));
    expect(
        tariffOf(
            RoamingNetwork.parse(
                inherited([alternative, base], {
                    elements: defined(own['elements']),
                }),
            ).effectiveContent,
        )['elements'],
    ).toEqual(defined(own['elements']));

    for (const property of ['currency', 'elements']) {
        const incomplete = inherited([base]);
        Reflect.deleteProperty(firstOf(firstOf(incomplete, 'chargingStationOperators'), 'chargingTariffTemplates'), property);
        expect(refusal(incomplete)).toContain('no ' + property);
    }
});

test('checks every strong group membership against its own operator', () => {
    const network = rich(({ gef }) => {
        gef['energyMeterGroups'] = [
            {
                '@id': 'operator-meters',
                energyMeterIds: ['DE*GEF*M1*1'],
                created: defined(gef['created']),
                lastChange: defined(gef['lastChange']),
            },
        ];
    });
    expect(refusal(network)).toBe('taken');
    for (const [owner, groups, members, missing] of [
        ['chargingStationOperators', 'EVSEGroups', 'EVSEIds', 'DE*GEF*E999'],
        ['chargingStationOperators', 'chargingStationGroups', 'chargingStationIds', 'DE*GEF*S999'],
        ['chargingStationOperators', 'chargingPoolGroups', 'chargingPoolIds', 'DE*GEF*P999'],
        ['chargingStationOperators', 'chargingTariffGroups', 'chargingTariffIds', 'DE*GEF*T999'],
        ['chargingStationOperators', 'energyMeterGroups', 'energyMeterIds', 'gcp-meter-1'],
        ['gridOperators', 'energyMeterGroups', 'energyMeterIds', 'DE*GEF*M1*1'],
        ['parkingOperators', 'parkingSpaceGroups', 'parkingSpaceIds', 'gef-space-1'],
    ] as const) {
        const group = firstOf(firstOf(network, owner), groups);
        const original = defined(group[members]);
        group[members] = [missing];
        const error = refusal(network);
        expect(error).toContain(missing);
        expect(error).toMatch(/unknown|does not exist/u);
        group[members] = original;
    }
});

test('allows missing provider members while group changes leave the effective pools and their children intact', () => {
    const before = RoamingNetwork.parse(rich());
    const changed = rich(({ network, gef }) => {
        const provider = firstOf(network, 'eMobilityProviders');
        const group = firstOf(provider, 'EVSEGroups');
        group['EVSEIds'] = ['DE*GEF*E999'];
        const meta = { created: defined(group['created']), lastChange: defined(group['lastChange']) };
        provider['chargingStationGroups'] = [{ '@id': 'DE*GDF*SG_X', chargingStationIds: ['DE*GEF*S999'], ...meta }];
        provider['chargingPoolGroups'] = [{ '@id': 'DE*GDF*PG_X', chargingPoolIds: ['DE*GEF*P999'], ...meta }];
        firstOf(gef, 'EVSEGroups')['EVSEIds'] = ['DE*GEF*E1*1'];
    });
    const after = RoamingNetwork.parse(changed);
    const pools = (version: RoamingNetwork): unknown =>
        firstOf(version.effectiveContent, 'chargingStationOperators')['chargingPools'];
    expect(pools(after)).toEqual(pools(before));
    expect(after.effectiveTreeETag('sha256')).not.toEqual(before.effectiveTreeETag('sha256'));
    firstOf(firstOf(changed, 'eMobilityProviders'), 'chargingPoolGroups')['@id'] = 'DE*ABC*PG_X';
    expect(refusal(changed)).toContain('DE*ABC*PG_X');
});
