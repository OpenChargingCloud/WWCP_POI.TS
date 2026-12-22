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

import { Decimal } from '../../json/decimal.ts';
import { type JSONObject, get, type JSONValue, isObject, asText, isArray } from '../../json/value.ts';
import { evTalerMerchantOf } from '../evTaler.ts';
import {
    type Checked,
    caught,
    providerId,
    Refused,
    children,
    metadata,
    evseGroupId,
    stationGroupId,
    poolGroupId,
    objectsOf,
    idOf,
    thrown,
    freeId,
    contextOf,
    i18n,
    enumeration,
    text,
    errorOf,
    texts,
    optionalDecimal,
    first,
    withoutTimestamps,
    gridOperatorId,
    textError,
    url,
    phoneNumber,
    type Id,
    caseId,
    operatorId,
    styxText,
    eMailAddressError,
} from '../poiJSON.ts';
import { contact, addressError, geoLocationError, dataLicenses, brand as brandOf } from '../poiValues.ts';
import { checkOperator } from '../references.ts';
import { trimmed } from '../versionTexts.ts';
import { header, named, keysError, licensesChecked, keysChecked, collection, idsAt, notPositive, isNegative } from './common.ts';
import { chargingPool, evseTemplate, chargingStationTemplate, chargingPoolTemplate } from './infrastructure.ts';
import {
    memberGroups,
    embeddedEnergyMeter,
    energyMeterTemplates,
    energyMeterGroups,
    group,
    EVSE_GROUP,
    CHARGING_STATION_GROUP,
    CHARGING_POOL_GROUP,
    CHARGING_TARIFF_GROUP,
} from './meters.ts';
import {
    parkingGarage,
    parkingSpace,
    parkingSensor,
    parkingSpaceTemplate,
    parkingSpaceGroup,
    parkingProduct,
} from './parking.ts';
import { chargingTariffOffer, chargingTariffTemplate, chargingTariff } from './tariffs.ts';

/** An e-mobility provider as `EMobilityProvider.TryParse` reads it. */
export const eMobilityProvider = (json: JSONObject): Checked =>
    caught('an e-mobility provider', () => {
        const id = header(json, 'e-mobility provider identification', providerId, 'eMobilityProvider', 'e-mobility provider');

        if (id instanceof Refused) return id.error;

        const error =
            named(json) ??
            contact(json) ??
            keysError(json) ??
            memberGroups(json) ??
            children(json, 'chargingTariffOffers', 'chargingTariffOfferIds', 'charging tariff offers', chargingTariffOffer) ??
            metadata(json);

        if (error !== undefined) return error;

        const name = `the e-mobility provider '${id.text}'`;

        licensesChecked(json, name);
        keysChecked(json, name);

        const groups = [
            ['EVSEGroups', evseGroupId, 'EVSE group'],
            ['chargingStationGroups', stationGroupId, 'charging station group'],
            ['chargingPoolGroups', poolGroupId, 'charging pool group'],
        ] as const;

        for (const [property, parser, description] of groups)
            collection(objectsOf(get(json, property)), parser, description, name);

        for (const [property, parser] of groups)
            for (const groupId of objectsOf(get(json, property))
                .flatMap(item => idOf(item, parser) ?? [])
                .sort((left, right) => (left.text < right.text ? -1 : left.text > right.text ? 1 : 0))) {
                const ofProvider = providerId(groupId.text.slice(0, 6));
                if (ofProvider?.key !== id.key)
                    throw thrown(`The group '${groupId.text}' does not belong to ${name}!`, 'EVSEGroups');
            }

        const offers = objectsOf(get(json, 'chargingTariffOffers'));

        collection(offers, freeId, 'charging tariff offer', name);

        for (const offer of [...offers].sort((left, right) => ordinalOf(left, right)))
            if (get(offer, 'sessions') !== undefined || idsAt(offer, 'eMobilityProviderIds', providerId).length > 0)
                throw thrown(
                    `The charging tariff offer '${idOf(offer, freeId)?.text ?? ''}' of ${name} is for sessions with its own contracts: it must name neither sessions nor e-mobility providers!`,
                    'ChargingTariffOffers',
                );

        return undefined;
    });

/** Two entities in the ordinal order of their identifications, as a POICollection holds them. */
const ordinalOf = (left: JSONObject, right: JSONObject): number => {
    const [a, b] = [idOf(left, freeId)?.text ?? '', idOf(right, freeId)?.text ?? ''];
    return a < b ? -1 : a > b ? 1 : 0;
};

/** The maintainer of a grid connection point (`POIPartyId.TryParse`): a type and an identification of a party. */
function maintainer(value: JSONValue, id: string): Checked {
    const error = ((): Checked => {
        if (isObject(value) && get(value, '@context') !== undefined && get(value, '@context') !== contextOf('partyId'))
            return `The JSON-LD context of the party must be '${contextOf('partyId')}'!`;

        if (!isObject(value)) return 'A party must be { "entityType", "entityId" }!';

        const type = get(value, 'entityType');
        const entityId = get(value, 'entityId');

        return typeof type !== 'string' ||
            typeof entityId !== 'string' ||
            Object.keys(value).length !== (get(value, '@context') === undefined ? 2 : 3) ||
            trimmed(type) === '' ||
            trimmed(entityId) === ''
            ? 'A party must be { "entityType", "entityId" }!'
            : undefined;
    })();

    return error === undefined ? undefined : `Invalid maintainer of the grid connection point '${id}': ${error}`;
}

/** A grid connection point as `GridConnectionPoint.TryParse` reads it. */
const gridConnectionPoint = (json: JSONObject): Checked =>
    caught('a grid connection point', () => {
        const id = header(json, 'grid connection point identification', freeId, 'gridConnectionPoint', 'grid connection point');

        if (id instanceof Refused) return id.error;

        const powers = [
            ['contractedImportPower', 'contracted import power'],
            ['contractedExportPower', 'contracted export power'],
            ['contractedImportApparentPower', 'contracted import apparent power'],
            ['contractedExportApparentPower', 'contracted export apparent power'],
        ] as const;

        const by = get(json, 'maintainedBy');

        const error =
            (get(json, 'gridOperator') !== undefined || get(json, 'gridOperatorId') !== undefined
                ? `The grid connection point '${id.text}' is embedded in its grid operator: it names none!`
                : undefined) ??
            (by === undefined ? undefined : maintainer(by, id.text)) ??
            i18n(json, 'name') ??
            i18n(json, 'description') ??
            addressError(json, 'address', 'address') ??
            geoLocationError(json, 'geoLocation', 'geo location') ??
            enumeration(json, 'voltageLevel', 'voltage level', [
                'LowVoltage',
                'MediumVoltage',
                'HighVoltage',
                'ExtraHighVoltage',
            ]) ??
            enumeration(json, 'connectionType', 'grid connection type', [
                'Unknown',
                'AC_SinglePhase',
                'AC_SinglePhase_L0',
                'AC_SinglePhase_L1',
                'AC_SinglePhase_L2',
                'AC_ThreePhases',
            ]) ??
            text(json, 'connectionAgreementId', 'connection agreement identification') ??
            text(json, 'networkLocationId', 'network location identification') ??
            errorOf(texts(json, 'marketLocationIds', 'market location identifications')) ??
            errorOf(texts(json, 'meteringLocationIds', 'metering location identifications')) ??
            embeddedEnergyMeter(json) ??
            errorOf(optionalDecimal(json, 'nominalVoltage', 'nominal voltage')) ??
            errorOf(optionalDecimal(json, 'nominalFrequency', 'nominal frequency')) ??
            first(
                ...powers.map(
                    ([property, description]) =>
                        (): Checked =>
                            errorOf(optionalDecimal(json, property, description)),
                ),
            ) ??
            withoutTimestamps(json);

        if (error !== undefined) return error;

        const of = `the grid connection point '${id.text}'`;

        if (isObject(by) && by['entityType'] !== 'ChargingStationOperator' && by['entityType'] !== 'ParkingOperator')
            throw thrown(
                `Besides its grid operator, the grid connection point '${id.text}' can only be maintained by a charging station operator or a parking operator, not by ${partyText(by)}!`,
            );

        if (['nominalVoltage', 'nominalFrequency'].some(property => notPositive(json, property)))
            throw thrown(`The nominal voltage and frequency of ${of} must be positive!`);

        const contracted = powers.map(([property]) => optionalDecimal(json, property, property));

        if (contracted.some(isNegative)) throw thrown(`The contracted powers of ${of} must not be negative!`);

        const [importPower, exportPower, importApparent, exportApparent] = contracted;
        const exceeds = (power: Decimal | undefined | Refused, apparent: Decimal | undefined | Refused): boolean =>
            power instanceof Decimal && apparent instanceof Decimal && power.compareTo(apparent) > 0;

        if (exceeds(importPower, importApparent) || exceeds(exportPower, exportApparent))
            throw thrown(`A contracted active power of ${of} must not exceed its apparent power!`);

        for (const [property, description] of [
            ['connectionAgreementId', 'connection agreement identification'],
            ['networkLocationId', 'network location identification'],
        ] as const) {
            const value = get(json, property);
            if (typeof value === 'string' && trimmed(value) === '') throw thrown(`A ${description} must not be empty!`);
        }

        for (const [property, description] of [
            ['marketLocationIds', 'market location identification'],
            ['meteringLocationIds', 'metering location identification'],
        ] as const) {
            const given = texts(json, property, '');
            const list = given instanceof Refused ? [] : given.map(trimmed);
            if (list.some(item => item === '')) throw thrown(`A ${description} must not be empty!`);
            if (new Set(list).size !== list.length) throw thrown(`A ${description} must not be given twice!`);
        }

        return undefined;
    });

/** A party as `POIPartyId.ToString` names it: "the ChargingStationOperator 'DE*GEF'". */
export const partyText = (party: JSONObject): string =>
    party['entityType'] === 'RoamingNetworkOperator'
        ? asText(party['entityId']) === ''
            ? 'the roaming network operator, of which this roaming network has none'
            : `the roaming network operator '${asText(party['entityId'])}'`
        : `the ${asText(party['entityType'])} '${asText(party['entityId'])}'`;

/** The meters of the grid connection points of a grid operator, by their identifications. */
const gridMeters = (json: JSONObject): JSONObject[] =>
    objectsOf(get(json, 'gridConnectionPoints')).flatMap(point => (isObject(point['energyMeter']) ? [point['energyMeter']] : []));

/** A grid operator as `GridOperator.TryParse` reads it. */
export const gridOperator = (json: JSONObject): Checked =>
    caught('a grid operator', () => {
        const id = header(json, 'grid operator identification', gridOperatorId, 'gridOperator', 'grid operator');

        if (id instanceof Refused) return id.error;

        const error =
            text(json, 'dataSource', 'data source') ??
            i18n(json, 'name') ??
            i18n(json, 'description') ??
            addressError(json, 'address', 'address') ??
            textError(json, 'homepage', 'homepage', url) ??
            textError(json, 'hotline', 'hotline phone number', phoneNumber) ??
            children(json, 'gridConnectionPoints', 'gridConnectionPointIds', 'grid connection points', gridConnectionPoint) ??
            energyMeterTemplates(json) ??
            energyMeterGroups(json) ??
            keysError(json) ??
            metadata(json);

        if (error !== undefined) return error;

        const name = `the grid operator '${id.text}'`;

        keysChecked(json, name);
        collection(objectsOf(get(json, 'gridConnectionPoints')), freeId, 'grid connection point', name);
        collection(objectsOf(get(json, 'energyMeterGroups')), freeId, 'energy meter group', name);

        const meters = new Set(gridMeters(json).flatMap(meter => idOf(meter, freeId)?.key ?? []));

        for (const meterGroup of sorted(objectsOf(get(json, 'energyMeterGroups'))))
            for (const member of sortedIds(idsAt(meterGroup, 'energyMeterIds', freeId)))
                if (!meters.has(member.key))
                    throw thrown(
                        `The member '${member.text}' of the group '${idOf(meterGroup, freeId)?.text ?? ''}' is unknown at ${name}!`,
                        'EnergyMeterGroups',
                    );

        collection(objectsOf(get(json, 'energyMeterTemplates')), freeId, 'energy meter template', name);

        const templates = new Set(
            objectsOf(get(json, 'energyMeterTemplates')).flatMap(template => idOf(template, freeId)?.key ?? []),
        );

        for (const point of sorted(objectsOf(get(json, 'gridConnectionPoints')))) {
            const meter = point['energyMeter'];
            if (!isObject(meter)) continue;
            for (const templateId of idsAt(meter, 'templateIds', freeId))
                if (!templates.has(templateId.key))
                    throw thrown(
                        `The template '${templateId.text}' of the energy meter '${idOf(meter, freeId)?.text ?? ''}' is unknown at ${name}!`,
                        'EnergyMeterTemplates',
                    );
        }

        return undefined;
    });

/** Entities in the ordinal order of their identifications, as their POICollection holds them. */
export const sorted = (entities: readonly JSONObject[]): JSONObject[] => [...entities].sort(ordinalOf);

/** Identifications in the ordinal order of their texts. */
export const sortedIds = (list: readonly Id[]): Id[] =>
    [...list].sort((left, right) => (left.text < right.text ? -1 : left.text > right.text ? 1 : 0));

/** A parking operator as `ParkingOperator.TryParse` reads it, with its garages, spaces, sensors, templates, groups and products. */
export const parkingOperator = (json: JSONObject): Checked =>
    caught('a parking operator', () => {
        const id = header(json, 'parking operator identification', freeId, 'parkingOperator', 'parking operator');

        if (id instanceof Refused) return id.error;

        const lists = [
            ['parkingGarages', 'parkingGarageIds', 'parking garages', parkingGarage, 'parking garage', freeId],
            ['parkingSpaces', 'parkingSpaceIds', 'parking spaces', parkingSpace, 'parking space', freeId],
            ['parkingSensors', 'parkingSensorIds', 'parking sensors', parkingSensor, 'parking sensor', freeId],
            [
                'parkingSpaceTemplates',
                'parkingSpaceTemplateIds',
                'parking space templates',
                parkingSpaceTemplate,
                'parking space template',
                freeId,
            ],
            [
                'parkingSpaceGroups',
                'parkingSpaceGroupIds',
                'parking space groups',
                parkingSpaceGroup,
                'parking space group',
                freeId,
            ],
            ['parkingProducts', 'parkingProductIds', 'parking products', parkingProduct, 'parking product', caseId],
        ] as const;

        const error =
            text(json, 'dataSource', 'data source') ??
            i18n(json, 'name') ??
            i18n(json, 'description') ??
            addressError(json, 'address', 'address') ??
            textError(json, 'homepage', 'homepage', url) ??
            textError(json, 'hotline', 'hotline phone number', phoneNumber) ??
            first(
                ...lists.map(
                    ([property, idsProperty, description, reader]) =>
                        (): Checked =>
                            children(json, property, idsProperty, description, reader),
                ),
            ) ??
            keysError(json) ??
            metadata(json);

        if (error !== undefined) return error;

        const name = `the parking operator '${id.text}'`;

        keysChecked(json, name);

        for (const [property, , , , description, parser] of lists)
            collection(objectsOf(get(json, property)), parser, description, name);

        const known = (property: string, parser: (text: string) => Id | undefined): Set<string> =>
            new Set(objectsOf(get(json, property)).flatMap(item => idOf(item, parser)?.key ?? []));

        const products = known('parkingProducts', caseId);
        const garages = known('parkingGarages', freeId);
        const sensors = known('parkingSensors', freeId);
        const spaces = known('parkingSpaces', freeId);
        const templates = known('parkingSpaceTemplates', freeId);

        for (const [property, kind] of [
            ['parkingGarages', 'parking garage'],
            ['parkingSpaces', 'parking space'],
            ['parkingSpaceTemplates', 'parking space template'],
        ] as const)
            for (const owner of sorted(objectsOf(get(json, property))))
                for (const product of sortedIds(idsAt(owner, 'parkingProductIds', caseId)))
                    if (!products.has(product.key))
                        throw thrown(
                            `The parking product '${product.text}' of the ${kind} '${idOf(owner, freeId)?.text ?? ''}' is unknown at ${name}!`,
                            'ParkingProducts',
                        );

        for (const spaceGroup of sorted(objectsOf(get(json, 'parkingSpaceGroups'))))
            for (const member of sortedIds(idsAt(spaceGroup, 'parkingSpaceIds', freeId)))
                if (!spaces.has(member.key))
                    throw thrown(
                        `The parking space '${member.text}' of the parking space group '${idOf(spaceGroup, freeId)?.text ?? ''}' is unknown at ${name}!`,
                        'ParkingSpaceGroups',
                    );

        for (const [property, kind, parameter] of [
            ['parkingSpaces', 'parking space', 'ParkingSpaces'],
            ['parkingSpaceTemplates', 'parking space template', 'ParkingSpaceTemplates'],
        ] as const)
            for (const owner of sorted(objectsOf(get(json, property)))) {
                const ownerId = idOf(owner, freeId)?.text ?? '';
                const garage = idOf(owner, freeId, 'parkingGarageId');
                if (garage !== undefined && !garages.has(garage.key))
                    throw thrown(
                        `The parking garage '${garage.text}' of the ${kind} '${ownerId}' is unknown at ${name}!`,
                        parameter,
                    );
                for (const sensor of sortedIds(idsAt(owner, 'parkingSensorIds', freeId)))
                    if (!sensors.has(sensor.key))
                        throw thrown(
                            `The parking sensor '${sensor.text}' of the ${kind} '${ownerId}' is unknown at ${name}!`,
                            parameter,
                        );
            }

        for (const space of sorted(objectsOf(get(json, 'parkingSpaces'))))
            for (const template of idsAt(space, 'templateIds', freeId))
                if (!templates.has(template.key))
                    throw thrown(
                        `The template '${template.text}' of the parking space '${idOf(space, freeId)?.text ?? ''}' is unknown at ${name}!`,
                        'ParkingSpaceTemplates',
                    );

        return undefined;
    });

// ---------------------------------------------------------------------------------------------------------------------------
// The charging station operator

/** A charging station operator as `ChargingStationOperator.TryParse` reads it, then constructs it (`references.ts`). */
export const chargingStationOperator =
    (of: 'version' | 'change set') =>
    (json: JSONObject): Checked =>
        caught('a charging station operator', () => {
            if (Object.keys(json).length === 0) return 'The given JSON object must not be null or empty!';

            const id = header(
                json,
                'charging station operator identification',
                operatorId,
                'chargingStationOperator',
                'charging station operator',
            );

            if (id instanceof Refused) return id.error;

            const merchant = get(json, 'evTaler');

            const error =
                i18n(json, 'name') ??
                i18n(json, 'description') ??
                styxText(json, 'dataSource', 'data source') ??
                dataLicenses(json) ??
                addressError(json, 'address', 'address') ??
                geoLocationError(json, 'geoLocation', 'geo location') ??
                operatorLogos(json) ??
                textError(json, 'telephone', 'telephone number', phoneNumber) ??
                eMailAddressError(json, 'eMailAddress', 'e-mail address') ??
                textError(json, 'homepage', 'homepage', url) ??
                textError(json, 'hotline', 'hotline phone number', phoneNumber) ??
                textError(json, 'termsAndConditions', 'terms and conditions URL', url) ??
                textError(json, 'webPaymentURL', 'web payment URL', url) ??
                (merchant === undefined
                    ? undefined
                    : ((): Checked => {
                          const read = evTalerMerchantOf(merchant);
                          return typeof read === 'string' ? read : undefined;
                      })()) ??
                children(json, 'chargingPools', 'chargingPoolIds', 'charging pools', chargingPool) ??
                children(json, 'EVSEGroups', 'EVSEGroupIds', 'EVSEGroups', group(EVSE_GROUP)) ??
                children(
                    json,
                    'chargingStationGroups',
                    'chargingStationGroupIds',
                    'ChargingStationGroups',
                    group(CHARGING_STATION_GROUP),
                ) ??
                children(json, 'chargingPoolGroups', 'chargingPoolGroupIds', 'ChargingPoolGroups', group(CHARGING_POOL_GROUP)) ??
                children(
                    json,
                    'chargingTariffGroups',
                    'chargingTariffGroupIds',
                    'ChargingTariffGroups',
                    group(CHARGING_TARIFF_GROUP),
                ) ??
                energyMeterGroups(json) ??
                children(json, 'EVSETemplates', 'EVSETemplateIds', 'EVSE templates', evseTemplate) ??
                children(
                    json,
                    'chargingStationTemplates',
                    'chargingStationTemplateIds',
                    'charging station templates',
                    chargingStationTemplate,
                ) ??
                children(
                    json,
                    'chargingPoolTemplates',
                    'chargingPoolTemplateIds',
                    'charging pool templates',
                    chargingPoolTemplate,
                ) ??
                children(
                    json,
                    'chargingTariffTemplates',
                    'chargingTariffTemplateIds',
                    'charging tariff templates',
                    chargingTariffTemplate,
                ) ??
                energyMeterTemplates(json) ??
                children(json, 'parkingSpaces', 'parkingSpaceIds', 'parking spaces', parkingSpace) ??
                children(json, 'chargingTariffOffers', 'chargingTariffOfferIds', 'charging tariff offers', chargingTariffOffer) ??
                children(json, 'brands', 'brandIds', 'brands', brandOf) ??
                children(json, 'chargingTariffs', 'chargingTariffIds', 'charging tariffs', chargingTariff) ??
                keysError(json) ??
                metadata(json);

            if (error !== undefined) return error;

            keysChecked(json, `the charging station operator '${id.text}'`);

            return checkOperator(json, id.text, of);
        });

/** The logos of a charging station operator, read by its own `TryParseOptionalText`. */
function operatorLogos(json: JSONObject): Checked {
    const value = get(json, 'logos');
    if (value === undefined) return undefined;
    if (!isArray(value) || value.length > 1 || (value.length === 1 && !isObject(value[0])))
        return 'The logos must be a JSON array of at most one logo object!';
    const logo = value[0];
    if (!isObject(logo)) return undefined;
    return textError(logo, 'uri', 'logo URI', url) ?? (get(logo, 'uri') === undefined ? 'A logo requires an URI!' : undefined);
}
