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

import { numberText } from '../../common.ts';
import { canonicalJSON } from '../../json/canonical.ts';
import { Decimal } from '../../json/decimal.ts';
import { type JSONObject, get, type JSONValue, isArray, isObject } from '../../json/value.ts';
import { ignoringCase } from '../identifications.ts';
import {
    type Id,
    idOf,
    idsOf,
    freeId,
    poolId,
    stationId,
    evseId,
    stationTemplateId,
    evseTemplateId,
    tariffId,
    tariffTemplateId,
    optionalDecimal,
    timestampOf,
} from '../poiJSON.ts';
import { trimmed } from '../versionTexts.ts';
import { objectsAt, isGiven, textOf, sortedAt } from './collections.ts';
import { indexes, type EffectiveStation, type Network } from './scope.ts';

export function templateIndex(
    owner: JSONObject,
    property: string,
    parser: (text: string) => Id | undefined,
): Map<string, JSONObject> {
    let ofOwner = indexes().templates.get(owner);

    if (ofOwner === undefined) {
        ofOwner = new Map<string, Map<string, JSONObject>>();
        indexes().templates.set(owner, ofOwner);
    }

    let index = ofOwner.get(property);

    if (index === undefined) {
        index = new Map<string, JSONObject>();
        for (const template of objectsAt(owner, property)) {
            const key = idOf(template, parser)?.key;
            if (key !== undefined && !index.has(key)) index.set(key, template);
        }
        ofOwner.set(property, index);
    }

    return index;
}

/** The templates of the given property of its owner the given member names, in its order; unknown ones left out. */
export function templatesOf(
    member: JSONObject,
    owner: JSONObject,
    property: string,
    parser: (text: string) => Id | undefined,
): JSONObject[] {
    const index = templateIndex(owner, property, parser);
    return idsOf(get(member, 'templateIds'), parser).flatMap(id => {
        const template = index.get(id.key);
        return template === undefined ? [] : [template];
    });
}

/** The member with the single values of its templates where it has none, and its lists united with theirs. */
function withTemplates(
    member: JSONObject,
    templates: readonly JSONObject[],
    singles: readonly string[],
    unions: Readonly<Record<string, (value: JSONValue) => string>>,
): JSONObject {
    if (templates.length === 0) return member;

    const effective: JSONObject = { ...member };

    // The value of the first template giving one.
    for (const property of singles)
        if (!isGiven(get(member, property)))
            for (const template of templates) {
                const given = get(template, property);
                if (isGiven(given)) {
                    effective[property] = given;
                    break;
                }
            }

    for (const [property, key] of Object.entries(unions)) {
        // No template adds to the list: it is the own one, as it is.
        if (!templates.some(template => isArray(get(template, property)))) continue;

        const own = get(member, property);
        const items = isArray(own) ? [...own] : [];
        const taken = new Set(items.map(key));
        for (const template of templates) {
            const values = get(template, property);
            for (const item of isArray(values) ? values : [])
                if (!taken.has(key(item))) {
                    taken.add(key(item));
                    items.push(item);
                }
        }
        if (items.length > 0) effective[property] = items;
    }

    return effective;
}

const byText = (value: JSONValue): string => (typeof value === 'string' ? ignoringCase(trimmed(value)) : canonicalJSON(value));

const byRelease = (value: JSONValue): string =>
    isObject(value) && typeof value['transparencySoftwareId'] === 'string'
        ? ignoringCase(trimmed(value['transparencySoftwareId']))
        : canonicalJSON(value);

const METER_SINGLES = ['role', 'manufacturerId', 'modelId', 'modelURL', 'hardwareRevision', 'firmwareVersion'];

const METER_UNIONS = { transparencySoftwareStatus: byRelease, signatureMethods: byText, certificateIds: byText };

const STATION_SINGLES = [
    'physicalReference',
    'address',
    'geoLocation',
    'hotline',
    'webPaymentURL',
    'manufacturerId',
    'modelId',
    'modelURL',
    'hardwareRevision',
    'firmwareVersion',
    'openingTimes',
    'accessibility',
    'calibrationInfo',
    'certificationInfo',
    'maxPower',
];

const STATION_UNIONS = {
    transparencySoftwareStatus: byRelease,
    vehicleTypes: byText,
    euVehicleCategories: byText,
    features: byText,
    parkingSpaceIds: byText,
    certificateIds: byText,
    signatureMethods: byText,
};

const EVSE_SINGLES = [
    'physicalReference',
    'maxVoltage',
    'maxCurrent',
    'maxPower',
    'geoLocation',
    'maxReservationDuration',
    'reachDistance',
    'operationTimeout',
    'extendedOperationTimeout',
    'floorLevel',
];

/** An energy meter with what the templates of its owner give it (`EnergyMeterTemplate.Effective`), once while it is checked. */
function effectiveMeter(meter: JSONObject, owner: JSONObject): JSONObject {
    const ofMeter = indexes().effectiveMeter.get(meter) ?? new Map<JSONObject, JSONObject>();
    const known = ofMeter.get(owner);

    if (known !== undefined) return known;

    const effective = withTemplates(
        meter,
        templatesOf(meter, owner, 'energyMeterTemplates', freeId),
        METER_SINGLES,
        METER_UNIONS,
    );

    ofMeter.set(owner, effective);
    indexes().effectiveMeter.set(meter, ofMeter);

    return effective;
}

/** The templates of a member as WWCP_POI3 names them in a message: "with the properties of its templates 'A', 'B'". */
const withNames = (templates: readonly JSONObject[], parser: (text: string) => Id | undefined): string =>
    templates.length === 0
        ? 'with what it embeds as it is at runtime'
        : `with the properties of its templates ${templates.map(template => `'${textOf(template, parser)}'`).join(', ')}`;

/** The charging pools of an operator, ordinally, and their charging stations, ordinally. */
export const poolsOf = (operator: JSONObject): readonly JSONObject[] => sortedAt(operator, 'chargingPools', poolId);

export const stationsOf = (pool: JSONObject): readonly JSONObject[] => sortedAt(pool, 'chargingStations', stationId);

export const evsesOf = (station: JSONObject): readonly JSONObject[] => sortedAt(station, 'EVSEs', evseId);

/** The effective charging stations of an operator, pools and stations ordinally. */
export function effectiveStations(operator: JSONObject): readonly EffectiveStation[] {
    const known = indexes().effectiveStations.get(operator);

    if (known !== undefined) return known;

    const stations = poolsOf(operator).flatMap(pool =>
        stationsOf(pool).map((station): EffectiveStation => {
            const ofStation = templatesOf(station, operator, 'chargingStationTemplates', stationTemplateId);
            let rebuilt = ofStation.length > 0;

            const evses = evsesOf(station).map(evse => {
                const ofEVSE = templatesOf(evse, operator, 'EVSETemplates', evseTemplateId);
                const meter = get(evse, 'energyMeter');
                if (ofEVSE.length > 0 || (isObject(meter) && idsOf(get(meter, 'templateIds'), freeId).length > 0)) rebuilt = true;
                const effective = withTemplates(evse, ofEVSE, EVSE_SINGLES, {});
                return isObject(meter) ? { ...effective, energyMeter: effectiveMeter(meter, operator) } : effective;
            });

            const ownMeters = sortedAt(station, 'energyMeters', freeId).map(meter => effectiveMeter(meter, operator));
            const effective = withTemplates(station, ofStation, STATION_SINGLES, STATION_UNIONS);

            return {
                station: effective,
                id: textOf(station, stationId),
                evses,
                meters: [...ownMeters, ...evses.flatMap(evse => (isObject(evse['energyMeter']) ? [evse['energyMeter']] : []))],
                rebuilt:
                    rebuilt ||
                    objectsAt(station, 'energyMeters').some(meter => idsOf(get(meter, 'templateIds'), freeId).length > 0),
                with: withNames(ofStation, stationTemplateId),
            };
        }),
    );

    indexes().effectiveStations.set(operator, stations);

    return stations;
}

/** The energy meters of an operator (`EnergyMeters`): per pool its own, then per station its own and those of its EVSEs. */
export function metersOfOperator(operator: JSONObject): readonly JSONObject[] {
    const known = indexes().meters.get(operator);

    if (known !== undefined) return known;

    const meters = poolsOf(operator).flatMap(pool => [
        ...sortedAt(pool, 'energyMeters', freeId),
        ...stationsOf(pool).flatMap(station => [
            ...sortedAt(station, 'energyMeters', freeId),
            ...evsesOf(station).flatMap(evse => (isObject(evse['energyMeter']) ? [evse['energyMeter']] : [])),
        ]),
    ]);

    indexes().meters.set(operator, meters);

    return meters;
}

/** The energy meters of a grid operator: of its grid connection points, ordinally. */
const metersOfGridOperator = (gridOperator: JSONObject): JSONObject[] =>
    sortedAt(gridOperator, 'gridConnectionPoints', freeId).flatMap(point =>
        isObject(point['energyMeter']) ? [point['energyMeter']] : [],
    );

/** Every energy meter of the network with its owner (`AllEnergyMeters`): of the operators, then of the grid operators. */
export function allMeters(network: Network): readonly { meter: JSONObject; owner: JSONObject }[] {
    const known = indexes().allMeters.get(network);

    if (known !== undefined) return known;

    const meters = [
        ...network.operators.flatMap(operator => metersOfOperator(operator).map(meter => ({ meter, owner: operator }))),
        ...network.gridOperators.flatMap(gridOperator =>
            metersOfGridOperator(gridOperator).map(meter => ({ meter, owner: gridOperator })),
        ),
    ];

    indexes().allMeters.set(network, meters);

    return meters;
}

/** Every energy meter of the network as at runtime (`AllEffectiveEnergyMeters`). */
export function allEffectiveMeters(network: Network): readonly JSONObject[] {
    const known = indexes().effectiveMeters.get(network);

    if (known !== undefined) return known;

    const meters = allMeters(network).map(({ meter, owner }) => effectiveMeter(meter, owner));

    indexes().effectiveMeters.set(network, meters);

    return meters;
}

// ---------------------------------------------------------------------------------------------------------------------------
// The constructor of a charging station operator (ChargingStationOperator.cs)

/** The charging tariffs of an operator by their keys. */
export const keysAt = (json: JSONObject, property: string, parser: (text: string) => Id | undefined): Set<string> =>
    new Set(objectsAt(json, property).flatMap(entity => idOf(entity, parser)?.key ?? []));

/** What the constructor of a charging station operator refuses of its effective tariffs (`CalculateEffectiveChargingTariffs`). */
export function effectiveTariffError(operator: JSONObject): string | undefined {
    for (const tariff of sortedAt(operator, 'chargingTariffs', tariffId)) {
        const id = textOf(tariff, tariffId);
        const elements = (json: JSONObject): boolean =>
            isArray(get(json, 'elements')) && (get(json, 'elements') as JSONValue[]).length > 0;

        if (idsOf(get(tariff, 'templateIds'), tariffTemplateId).length === 0) {
            if (!isGiven(get(tariff, 'currency')))
                return `The charging tariff '${id}' has no currency, neither of its own nor of its templates!`;
            if (!elements(tariff)) return `The charging tariff '${id}' has no elements, neither of its own nor of its templates!`;
            continue;
        }

        const ofTariff = templatesOf(tariff, operator, 'chargingTariffTemplates', tariffTemplateId);
        const effective = withTemplates(
            tariff,
            ofTariff,
            ['currency', 'tariffURL', 'energyMix', 'tariffType', 'minPrice', 'maxPrice', 'validFrom', 'validUntil'],
            {},
        );
        const invalid = (error: string): string =>
            `The charging tariff '${id}' ${withNames(ofTariff, tariffTemplateId)} is invalid: ${error}`;

        const limit = (property: string, vat: string): Decimal | undefined => {
            const value = get(effective, property);
            const read = isObject(value) ? optionalDecimal(value, vat, '') : undefined;
            return read instanceof Decimal ? read : undefined;
        };

        const exceeds = (vat: string): boolean => {
            const [min, max] = [limit('minPrice', vat), limit('maxPrice', vat)];
            return min !== undefined && max !== undefined && min.compareTo(max) > 0;
        };

        if (
            isObject(get(effective, 'minPrice')) &&
            isObject(get(effective, 'maxPrice')) &&
            (exceeds('excludingVAT') || exceeds('includingVAT'))
        )
            return invalid(
                `The minimum price of the charging tariff '${id}' must not exceed its maximum price! (Parameter 'MinPrice')`,
            );

        const [validFrom, validUntil] = [get(effective, 'validFrom'), get(effective, 'validUntil')].map(value =>
            typeof value === 'string' ? timestampOf(value) : undefined,
        );

        if (validFrom !== undefined && validUntil !== undefined && validFrom >= validUntil)
            return invalid(`The charging tariff '${id}' must be valid from before it is valid until! (Parameter 'ValidFrom')`);

        if (!isGiven(get(effective, 'currency'))) return invalid('it has no currency, neither of its own nor of its templates!');

        if (!elements(tariff) && !ofTariff.some(elements))
            return invalid('it has no elements, neither of its own nor of its templates!');
    }

    return undefined;
}

/** The power of a charging station or an EVSE as a decimal, where it names one. */
export const powerOf = (json: JSONObject): Decimal | undefined => {
    const value = optionalDecimal(json, 'maxPower', '');
    return value instanceof Decimal ? value : undefined;
};

/** The error, when the maximum power of a charging station exceeds the one of all its EVSEs together, each naming its own. */
export function powerSum(station: JSONObject, evses: readonly JSONObject[], id: string): string | undefined {
    const maxPower = powerOf(station);
    const powers = evses.map(powerOf);

    if (maxPower === undefined || powers.length === 0 || powers.some(power => power === undefined)) return undefined;

    const sum = powers
        .filter(power => power !== undefined)
        .reduce(
            (left, right) => {
                const scale = Math.max(left.scale, right.scale);
                return new Decimal(
                    left.mantissa * 10n ** BigInt(scale - left.scale) + right.mantissa * 10n ** BigInt(scale - right.scale),
                    scale,
                );
            },
            new Decimal(0n, 0),
        );

    return maxPower.compareTo(sum) > 0
        ? `The maximum power of the charging station '${id}', ${numberText(maxPower)} W, must not exceed the ${numberText(sum)} W of all its EVSEs together! (Parameter 'MaxPower')`
        : undefined;
}
