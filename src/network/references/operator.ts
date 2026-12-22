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

import { type JSONObject, type JSONValue, isArray, isObject, get } from '../../json/value.ts';
import { namesEVTaler, EV_TALER_PAYMENT_OPTION } from '../evTaler.ts';
import {
    poolTemplateId,
    poolId,
    operatorId,
    thrown,
    type Id,
    stationId,
    evseId,
    freeId,
    tariffId,
    idsOf,
    evseGroupId,
    stationGroupId,
    poolGroupId,
    tariffGroupId,
    evseTemplateId,
    stationTemplateId,
    tariffTemplateId,
    idOf,
    type Checked,
    Thrown,
} from '../poiJSON.ts';
import { SECURE_DYNAMIC_QR_CODE } from '../poiValues.ts';
import { textOf, sortedAt, laterTwice, objectsAt, ordered, isGiven, textsAt } from './collections.ts';
import {
    poolsOf,
    templatesOf,
    stationsOf,
    evsesOf,
    metersOfOperator,
    keysAt,
    templateIndex,
    effectiveTariffError,
    effectiveStations,
    powerSum,
} from './effective.ts';
import { invalidGroupOrOffer } from './offers.ts';
import { whileChecking } from './scope.ts';

/**
 * The error, when a charging pool or a charging pool template names the payment option EVTaler, but its operator has no
 * merchant, or a charging pool as it is at runtime, with what its templates give it, names it without the authentication
 * mode SecureDynamicQRCode (`InvalidPaymentOption`; decision D8 of concepts/EVTaler.md): every EV Taler session names the
 * one-time password its EVSE gives right then. Templates themselves are not checked for the mode, only the pools.
 */
export const invalidPaymentOption = (operator: JSONObject): string | undefined =>
    whileChecking(() => paymentOptionError(operator));

/** Whether the given authentication modes name one of the type SecureDynamicQRCode. */
const namesSecureDynamicQRCode = (authenticationModes: JSONValue | undefined): boolean =>
    isArray(authenticationModes) && authenticationModes.some(mode => isObject(mode) && mode['type'] === SECURE_DYNAMIC_QR_CODE);

function paymentOptionError(operator: JSONObject): string | undefined {
    if (get(operator, 'evTaler') !== undefined) {
        // The effective charging pool: its own payment options and authentication modes united with those of its templates.
        for (const pool of poolsOf(operator)) {
            const effective = [pool, ...templatesOf(pool, operator, 'chargingPoolTemplates', poolTemplateId)];

            if (
                effective.some(entity => namesEVTaler(get(entity, 'paymentOptions'))) &&
                !effective.some(entity => namesSecureDynamicQRCode(get(entity, 'authenticationModes')))
            )
                return `The charging pool '${textOf(pool, poolId)}' names the payment option '${EV_TALER_PAYMENT_OPTION}' without the authentication mode '${SECURE_DYNAMIC_QR_CODE}': an EV Taler session names the one-time password its EVSE gives right then!`;
        }

        return undefined;
    }

    const id = textOf(operator, operatorId);

    for (const [property, parser, what] of [
        ['chargingPools', poolId, 'charging pool'],
        ['chargingPoolTemplates', poolTemplateId, 'charging pool template'],
    ] as const)
        for (const entity of sortedAt(operator, property, parser))
            if (namesEVTaler(get(entity, 'paymentOptions')))
                return `The ${what} '${textOf(entity, parser)}' names the payment option '${EV_TALER_PAYMENT_OPTION}', but its operator '${id}' has no EV Taler merchant!`;

    return undefined;
}

/**
 * What the constructor of a charging station operator of the given identification refuses of what it read, thrown as WWCP_POI3
 * throws it, in its order: charging pools of another operator or given twice, charging stations, EVSEs and energy meters
 * given twice in them; charging tariffs of another operator or given twice, tariffs of EVSEs and
 * connectors unknown; groups and templates given twice or of another operator, tariffs and templates they name unknown;
 * offers given twice or naming another operator; tariffs without a currency or elements, also of their templates; stations
 * whose templates give them more power than their EVSEs have; members of groups and groups of offers unknown; the payment
 * option EVTaler without a merchant. Of a version only: after a change set, WWCP_POI3 checks its groups, offers and payment
 * options after the last change (`invalidGroupOrOffer`).
 */
export function operatorConstruction(operator: JSONObject, id: string, of: 'version' | 'change set'): void {
    whileChecking(() => {
        construct(operator, id, of);
    });
}

function construct(operator: JSONObject, id: string, of: 'version' | 'change set'): void {
    const fail = (message: string, parameter?: string): never => {
        throw thrown(message, parameter);
    };

    const ofOperator = (entities: readonly JSONObject[], parser: (text: string) => Id | undefined, description: string): void => {
        const later = laterTwice(entities, parser);
        if (later !== undefined)
            fail(`The ${description} '${later}' of the operator '${id}' must not be given twice!`, 'Children');
    };

    const operatorOf = (entity: JSONObject, parser: (text: string) => Id | undefined): string =>
        textOf(entity, parser).slice(0, 6);

    // Charging pools, in their order, then each once.
    for (const pool of objectsAt(operator, 'chargingPools'))
        if (operatorOf(pool, poolId) !== id)
            fail(`The charging pool '${textOf(pool, poolId)}' does not belong to the operator '${id}'!`, 'ChargingPools');

    ofOperator(objectsAt(operator, 'chargingPools'), poolId, 'charging pool');

    // A charging station in two of its charging pools, an EVSE in two of its charging stations, an energy meter given twice
    // in them: proofs, price statements and evidence name them by their identifications alone.
    const stations = poolsOf(operator).flatMap(stationsOf);

    for (const [entities, parser, description] of [
        [stations, stationId, 'charging station'],
        [stations.flatMap(evsesOf), evseId, 'EVSE'],
        [metersOfOperator(operator), freeId, 'energy meter'],
    ] as const) {
        const later = laterTwice(entities, parser);
        if (later !== undefined)
            fail(`The ${description} '${later}' of the operator '${id}' must not be given twice!`, 'ChargingPools');
    }

    // Charging tariffs, in their order, then each once; then those of every EVSE and its connectors.
    for (const tariff of objectsAt(operator, 'chargingTariffs'))
        if (operatorOf(tariff, tariffId) !== id)
            fail(`The charging tariff '${textOf(tariff, tariffId)}' does not belong to the operator '${id}'!`, 'ChargingTariffs');

    ofOperator(objectsAt(operator, 'chargingTariffs'), tariffId, 'charging tariff');

    const tariffs = keysAt(operator, 'chargingTariffs', tariffId);

    for (const pool of poolsOf(operator))
        for (const station of stationsOf(pool))
            for (const evse of evsesOf(station)) {
                for (const tariff of ordered(idsOf(get(evse, 'chargingTariffIds'), tariffId)))
                    if (!tariffs.has(tariff.key))
                        fail(
                            `The charging tariff '${tariff.text}' of the EVSE '${textOf(evse, evseId)}' is unknown at the operator '${id}'!`,
                            'ChargingTariffs',
                        );
                for (const connector of sortedAt(evse, 'chargingConnectors', freeId))
                    for (const tariff of ordered(idsOf(get(connector, 'chargingTariffIds'), tariffId)))
                        if (!tariffs.has(tariff.key))
                            fail(
                                `The charging tariff '${tariff.text}' of the charging connector '${textOf(connector)}' of the EVSE '${textOf(evse, evseId)}' is unknown at the operator '${id}'!`,
                                'ChargingTariffs',
                            );
            }

    // Groups, each once, then of this operator; energy meter groups and parking spaces; brands.
    for (const [property, parser, description, parameter] of [
        ['EVSEGroups', evseGroupId, 'EVSE group', 'EVSEGroups'],
        ['chargingStationGroups', stationGroupId, 'charging station group', 'ChargingStationGroups'],
        ['chargingPoolGroups', poolGroupId, 'charging pool group', 'ChargingPoolGroups'],
        ['chargingTariffGroups', tariffGroupId, 'charging tariff group', 'ChargingTariffGroups'],
    ] as const) {
        ofOperator(objectsAt(operator, property), parser, description);
        for (const group of sortedAt(operator, property, parser))
            if (operatorOf(group, parser) !== id)
                fail(`The group '${textOf(group, parser)}' does not belong to the operator '${id}'!`, parameter);
    }

    ofOperator(objectsAt(operator, 'energyMeterGroups'), freeId, 'energy meter group');
    ofOperator(objectsAt(operator, 'parkingSpaces'), freeId, 'parking space');

    for (const space of sortedAt(operator, 'parkingSpaces', freeId))
        if (
            isGiven(get(space, 'parkingGarageId')) ||
            textsAt(space, 'parkingSensorIds').length > 0 ||
            textsAt(space, 'parkingProductIds').length > 0
        )
            fail(
                `The parking space '${textOf(space)}' of the operator '${id}' can be in no parking garage, and have no parking sensors or parking products: only those of a parking operator can!`,
                'ParkingSpaces',
            );

    ofOperator(objectsAt(operator, 'brands'), freeId, 'brand');

    // Templates, each once; of this operator, naming known tariffs; then the templates members name.
    const templateKinds = [
        ['EVSETemplates', evseTemplateId, 'EVSE template', 'EVSETemplates'],
        ['chargingStationTemplates', stationTemplateId, 'charging station template', 'ChargingStationTemplates'],
        ['chargingPoolTemplates', poolTemplateId, 'charging pool template', 'ChargingPoolTemplates'],
        ['chargingTariffTemplates', tariffTemplateId, 'charging tariff template', 'ChargingTariffTemplates'],
    ] as const;

    for (const [property, parser, description] of templateKinds) ofOperator(objectsAt(operator, property), parser, description);

    ofOperator(objectsAt(operator, 'energyMeterTemplates'), freeId, 'energy meter template');

    for (const [property, parser, , parameter] of templateKinds)
        for (const template of sortedAt(operator, property, parser)) {
            if (operatorOf(template, parser) !== id)
                fail(`The template '${textOf(template, parser)}' does not belong to the operator '${id}'!`, parameter);
            const tariff = property === 'chargingTariffTemplates' ? undefined : idOf(template, tariffId, 'chargingTariffId');
            if (tariff !== undefined && !tariffs.has(tariff.key))
                fail(
                    `The charging tariff '${tariff.text}' of the template '${textOf(template, parser)}' is unknown at the operator '${id}'!`,
                    parameter,
                );
        }

    const unknownTemplate = (
        member: JSONObject,
        memberParser: (text: string) => Id | undefined,
        what: string,
        property: string,
        parser: (text: string) => Id | undefined,
        parameter: string,
    ): void => {
        const known = templateIndex(operator, property, parser);
        for (const template of idsOf(get(member, 'templateIds'), parser))
            if (!known.has(template.key))
                fail(
                    `The template '${template.text}' of the ${what} '${textOf(member, memberParser)}' is unknown at the operator '${id}'!`,
                    parameter,
                );
    };

    for (const pool of poolsOf(operator))
        for (const station of stationsOf(pool))
            for (const evse of evsesOf(station))
                unknownTemplate(evse, evseId, 'EVSE', 'EVSETemplates', evseTemplateId, 'EVSETemplates');

    for (const pool of poolsOf(operator))
        for (const station of stationsOf(pool))
            unknownTemplate(
                station,
                stationId,
                'charging station',
                'chargingStationTemplates',
                stationTemplateId,
                'ChargingStationTemplates',
            );

    for (const pool of poolsOf(operator))
        unknownTemplate(pool, poolId, 'charging pool', 'chargingPoolTemplates', poolTemplateId, 'ChargingPoolTemplates');

    for (const tariff of sortedAt(operator, 'chargingTariffs', tariffId))
        unknownTemplate(
            tariff,
            tariffId,
            'charging tariff',
            'chargingTariffTemplates',
            tariffTemplateId,
            'ChargingTariffTemplates',
        );

    for (const meter of metersOfOperator(operator))
        unknownTemplate(meter, freeId, 'energy meter', 'energyMeterTemplates', freeId, 'EnergyMeterTemplates');

    // Offers, each once, naming no other operator.
    ofOperator(objectsAt(operator, 'chargingTariffOffers'), freeId, 'charging tariff offer');

    for (const offer of sortedAt(operator, 'chargingTariffOffers', freeId))
        for (const other of ordered(idsOf(get(offer, 'chargingStationOperatorIds'), operatorId)))
            if (other.text !== id)
                fail(
                    `The charging tariff offer '${textOf(offer)}' of the operator '${id}' must not name the operator '${other.text}'!`,
                    'ChargingTariffOffers',
                );

    // Its effective tariffs and charging stations.
    const tariffError = effectiveTariffError(operator);

    if (tariffError !== undefined) fail(tariffError);

    for (const station of effectiveStations(operator)) {
        const error = station.rebuilt ? powerSum(station.station, station.evses, station.id) : undefined;
        if (error !== undefined) fail(`The charging station '${station.id}' ${station.with} is invalid: ${error}`);
    }

    if (of === 'change set') return;

    const groupOrOffer = invalidGroupOrOffer(operator);

    if (groupOrOffer !== undefined) fail(groupOrOffer, 'ChargingTariffOffers');

    const paymentOption = invalidPaymentOption(operator);

    if (paymentOption !== undefined) fail(paymentOption, 'EVTaler');
}

/** What the constructor of the given charging station operator refuses, as its TryParse names it; undefined for nothing. */
export function checkOperator(operator: JSONObject, id: string, of: 'version' | 'change set' = 'version'): Checked {
    try {
        operatorConstruction(operator, id, of);
        return undefined;
    } catch (e) {
        if (e instanceof Thrown) return `The given JSON representation of a charging station operator is invalid: ${e.message}`;
        throw e;
    }
}
