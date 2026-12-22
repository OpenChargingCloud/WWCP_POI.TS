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
import { type JSONObject, get, asText, isArray } from '../../json/value.ts';
import { LANGUAGES as LANGUAGE_NAMES } from '../../qidigital/json.ts';
import type { Thrown } from '../poiJSON.ts';
import {
    type Checked,
    caught,
    freeId,
    Refused,
    nonNegative,
    errorOf,
    mandatoryId,
    nonEmpty,
    optionalBoolean,
    enumeration,
    ids,
    objects,
    flags,
    tariffId,
    optionalDecimal,
    raise,
    givenTwice,
    signOf,
    children,
    text,
    providerId,
    thrown,
    twice,
    objectsOf,
    idOf,
    evseId,
    i18n,
    evseTemplateId,
    metadata,
    textError,
    phoneNumber,
    url,
    exactText,
    stationId,
    object,
    stationTemplateId,
    keyed,
    poolId,
    poolTemplateId,
} from '../poiJSON.ts';
import {
    image,
    geoLocationError,
    brands,
    transparencySoftwareAssignment,
    addressError,
    measurementPublicKey,
    openingTimes,
    authenticationMode,
    idsByName,
    relatedLocation,
    dataLicenses,
    energyMix,
} from '../poiValues.ts';
import { unknownTimeZone } from '../timeZones.ts';
import { trimmed } from '../versionTexts.ts';
import {
    header,
    CURRENT_TYPES,
    namesAt,
    imagesAt,
    idsAt,
    isNegative,
    isGiven,
    CHARGING_MODES,
    collection,
    releasesAt,
    publicKeysAt,
} from './common.ts';
import { embeddedEnergyMeter, energyMeters } from './meters.ts';

// ---------------------------------------------------------------------------------------------------------------------------
// Charging connectors, EVSEs, charging stations, charging pools and their templates

/** A charging connector as `ChargingConnector.TryParse` reads it, then what `Validate` refuses of it. */
const chargingConnector = (json: JSONObject): Checked =>
    caught('a charging connector', () => {
        const id = header(json, 'charging connector identification', freeId, 'chargingConnector', 'charging connector');

        if (id instanceof Refused) return id.error;

        const cableLength = nonNegative(json, 'cableLength', 'cable length');
        const cableWeight = nonNegative(json, 'cableWeight', 'cable weight');
        const limits = ['maxVoltage', 'maxCurrent', 'maxPower'];

        const error =
            errorOf(mandatoryId(json, 'type', 'charging connector type', nonEmpty)) ??
            optionalBoolean(json, 'lockable', 'lockable') ??
            optionalBoolean(json, 'cableManagementSystem', 'cable management system') ??
            enumeration(json, 'format', 'charging connector format', ['SOCKET', 'CABLE']) ??
            errorOf(cableLength) ??
            errorOf(cableWeight) ??
            errorOf(ids(json, 'standards', 'standard', nonEmpty)) ??
            objects(json, 'images', 'images', image) ??
            flags(json, 'currentTypes', 'current type', CURRENT_TYPES) ??
            errorOf(ids(json, 'chargingTariffIds', 'charging tariff identification', tariffId)) ??
            errorOf(optionalDecimal(json, 'maxVoltage', 'maximum voltage')) ??
            errorOf(optionalDecimal(json, 'maxCurrent', 'maximum current')) ??
            errorOf(optionalDecimal(json, 'maxPower', 'maximum power'));

        if (error !== undefined) return error;

        const of = `the charging connector '${id.text}'`;

        raise(givenTwice(namesAt(json, 'standards'), `standard of ${of}`));
        raise(givenTwice(imagesAt(json), `image of ${of}`));
        raise(givenTwice(idsAt(json, 'chargingTariffIds', tariffId), `charging tariff of ${of}`));

        if (cableLength instanceof Decimal && signOf(cableLength) <= 0) return `The cable length of ${of} must be positive!`;

        if (cableWeight instanceof Decimal && signOf(cableWeight) <= 0) return `The cable weight of ${of} must be positive!`;

        if (limits.some(limit => isNegative(optionalDecimal(json, limit, ''))))
            return `The electrical limits of ${of} must not be negative!`;

        if (
            get(json, 'format') === 'SOCKET' &&
            (cableLength !== undefined || cableWeight !== undefined || isGiven(get(json, 'cableManagementSystem')))
        )
            return `The charging connector '${id.text}' is a socket: it has no cable of its own!`;

        return undefined;
    });

/** The charging connectors of an EVSE or an EVSE template. */
const chargingConnectors = (json: JSONObject): Checked =>
    children(json, 'chargingConnectors', 'chargingConnectorIds', 'charging connectors', chargingConnector);

/** What an EVSE and an EVSE template both read, from their geo location on. */
const evseProperties = (json: JSONObject): Checked =>
    geoLocationError(json, 'geoLocation', 'geo location') ??
    errorOf(nonNegative(json, 'maxReservationDuration', 'maximum reservation duration')) ??
    errorOf(nonNegative(json, 'operationTimeout', 'operation timeout')) ??
    errorOf(nonNegative(json, 'reachDistance', 'reach distance')) ??
    errorOf(ids(json, 'standards', 'standard', nonEmpty)) ??
    text(json, 'floorLevel', 'floor level') ??
    errorOf(ids(json, 'acceptedEMobilityProviderIds', 'accepted e-mobility provider identification', providerId));

/** What the constructors of an EVSE and an EVSE template refuse of their electrical limits and connectors. */
function evseConstruction(json: JSONObject, of: string): void {
    if (['maxVoltage', 'maxCurrent', 'maxPower'].some(limit => isNegative(optionalDecimal(json, limit, ''))))
        throw thrown(`The electrical limits of ${of} must not be negative!`);

    if (twice(objectsOf(get(json, 'chargingConnectors')).flatMap(connector => idOf(connector, freeId) ?? [])) !== undefined)
        throw thrown(`A charging connector of ${of} must not be given twice!`, 'ChargingConnectors');
}

/** An EVSE as `EVSE.TryParse` reads it. */
const evse = (json: JSONObject): Checked =>
    caught('an EVSE', () => {
        const id = header(json, 'EVSE identification', evseId, 'evse', 'EVSE');

        if (id instanceof Refused) return id.error;

        const error =
            i18n(json, 'name') ??
            i18n(json, 'description') ??
            text(json, 'dataSource', 'data source') ??
            text(json, 'physicalReference', 'physical reference') ??
            flags(json, 'currentTypes', 'current type', CURRENT_TYPES) ??
            flags(json, 'chargingModes', 'charging mode', CHARGING_MODES) ??
            errorOf(optionalDecimal(json, 'maxVoltage', 'maximum voltage')) ??
            errorOf(optionalDecimal(json, 'maxCurrent', 'maximum current')) ??
            errorOf(optionalDecimal(json, 'maxPower', 'maximum power')) ??
            chargingConnectors(json) ??
            embeddedEnergyMeter(json) ??
            errorOf(ids(json, 'chargingTariffIds', 'charging tariff identification', tariffId)) ??
            brands(json) ??
            objects(json, 'images', 'images', image) ??
            evseProperties(json) ??
            text(json, 'iso15118Certificate', 'ISO 15118 certificate') ??
            optionalBoolean(json, 'extendedOperationTimeout', 'extended operation timeout') ??
            errorOf(ids(json, 'templateIds', 'template identification', evseTemplateId)) ??
            metadata(json);

        if (error !== undefined) return error;

        const of = `the EVSE '${id.text}'`;

        raise(givenTwice(idsAt(json, 'templateIds', evseTemplateId), `template of ${of}`));
        evseConstruction(json, of);
        raise(givenTwice(idsAt(json, 'chargingTariffIds', tariffId), `charging tariff of ${of}`));
        collection(objectsOf(get(json, 'brands')), freeId, 'brand', of);
        raise(givenTwice(imagesAt(json), `image of ${of}`));
        raise(givenTwice(namesAt(json, 'standards'), `standard of ${of}`));
        raise(givenTwice(idsAt(json, 'acceptedEMobilityProviderIds', providerId), `accepted e-mobility provider of ${of}`));

        return undefined;
    });

/** An EVSE template as `EVSETemplate.TryParse` reads it. */
export const evseTemplate = (json: JSONObject): Checked =>
    caught('an EVSE template', () => {
        const id = header(json, 'EVSE template identification', evseTemplateId, 'evseTemplate', 'EVSE template');

        if (id instanceof Refused) return id.error;

        const error =
            i18n(json, 'name') ??
            i18n(json, 'description') ??
            text(json, 'dataSource', 'data source') ??
            textError(json, 'chargingTariffId', 'charging tariff identification', tariffId) ??
            text(json, 'physicalReference', 'physical reference') ??
            flags(json, 'currentTypes', 'current type', CURRENT_TYPES) ??
            flags(json, 'chargingModes', 'charging mode', CHARGING_MODES) ??
            errorOf(optionalDecimal(json, 'maxVoltage', 'maximum voltage')) ??
            errorOf(optionalDecimal(json, 'maxCurrent', 'maximum current')) ??
            errorOf(optionalDecimal(json, 'maxPower', 'maximum power')) ??
            chargingConnectors(json) ??
            brands(json) ??
            objects(json, 'images', 'images', image) ??
            evseProperties(json) ??
            optionalBoolean(json, 'extendedOperationTimeout', 'extended operation timeout') ??
            metadata(json);

        if (error !== undefined) return error;

        const of = `the EVSE template '${id.text}'`;

        evseConstruction(json, of);
        collection(objectsOf(get(json, 'brands')), freeId, 'brand', of);
        raise(givenTwice(imagesAt(json), `image of ${of}`));
        raise(givenTwice(namesAt(json, 'standards'), `standard of ${of}`));
        raise(givenTwice(idsAt(json, 'acceptedEMobilityProviderIds', providerId), `accepted e-mobility provider of ${of}`));

        return undefined;
    });

/** What a charging station and a charging station template both read, of their model, before their own lists. */
const stationModel = (json: JSONObject, serialNumber: boolean): Checked =>
    textError(json, 'hotline', 'hotline phone number', phoneNumber) ??
    textError(json, 'webPaymentURL', 'web payment URL', url) ??
    textError(json, 'manufacturerId', 'manufacturer identification', nonEmpty) ??
    textError(json, 'modelId', 'model identification', nonEmpty) ??
    textError(json, 'modelURL', 'model URL', url) ??
    (serialNumber ? textError(json, 'serialNumber', 'serial number', exactText) : undefined) ??
    textError(json, 'hardwareRevision', 'hardware revision', exactText) ??
    textError(json, 'firmwareVersion', 'firmware version', exactText) ??
    objects(json, 'transparencySoftwareStatus', 'transparency software status', transparencySoftwareAssignment) ??
    errorOf(ids(json, 'signatureMethods', 'signature method', nonEmpty));

/** What a charging station and a charging station template both read, from their vehicle types on. */
const stationLists = (json: JSONObject): Checked =>
    errorOf(ids(json, 'vehicleTypes', 'vehicle type', nonEmpty)) ??
    errorOf(ids(json, 'euVehicleCategories', 'EU vehicle category', nonEmpty)) ??
    textError(json, 'accessibility', 'accessibility', nonEmpty) ??
    errorOf(ids(json, 'features', 'charging station feature', nonEmpty)) ??
    textError(json, 'calibrationInfo', 'calibration information', url) ??
    textError(json, 'certificationInfo', 'certification information', url) ??
    errorOf(ids(json, 'parkingSpaceIds', 'parking space identification', freeId)) ??
    errorOf(ids(json, 'certificateIds', 'certificate identification', freeId)) ??
    errorOf(optionalDecimal(json, 'maxPower', 'maximum power'));

/** What the constructors of a charging station and a charging station template refuse of their lists, from the brands on. */
function stationListsConstruction(json: JSONObject, of: string): void {
    collection(objectsOf(get(json, 'brands')), freeId, 'brand', of);
    raise(givenTwice(imagesAt(json), `image of ${of}`));
    raise(givenTwice(namesAt(json, 'vehicleTypes'), `vehicle type of ${of}`));
    raise(givenTwice(namesAt(json, 'euVehicleCategories'), `EU vehicle category of ${of}`));
    raise(givenTwice(namesAt(json, 'features'), `feature of ${of}`));
    raise(givenTwice(idsAt(json, 'parkingSpaceIds', freeId), `parking space of ${of}`));
    raise(givenTwice(idsAt(json, 'certificateIds', freeId), `certificate of ${of}`));
}

/**
 * The error, when the maximum power of a charging station exceeds the one of all its EVSEs together, each naming its own;
 * the decimals as .NET writes them, here invariantly (WWCP_POI3 in the culture of its machine).
 */
export function powerSumError(station: JSONObject, evses: readonly JSONObject[], id: string): Thrown | undefined {
    const maxPower = optionalDecimal(station, 'maxPower', '');
    const powers = evses.map(item => optionalDecimal(item, 'maxPower', ''));

    if (!(maxPower instanceof Decimal) || powers.length === 0 || !powers.every(power => power instanceof Decimal))
        return undefined;

    const sum = powers
        .filter(power => power instanceof Decimal)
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
        ? thrown(
              `The maximum power of the charging station '${id}', ${numberText(maxPower)} W, must not exceed the ${numberText(sum)} W of all its EVSEs together!`,
              'MaxPower',
          )
        : undefined;
}

/** A charging station as `ChargingStation.TryParse` reads it. */
const chargingStation = (json: JSONObject): Checked =>
    caught('a charging station', () => {
        const id = header(json, 'charging station identification', stationId, 'chargingStation', 'charging station');

        if (id instanceof Refused) return id.error;

        const error =
            i18n(json, 'name') ??
            i18n(json, 'description') ??
            text(json, 'dataSource', 'data source') ??
            text(json, 'physicalReference', 'physical reference') ??
            addressError(json, 'address', 'address') ??
            geoLocationError(json, 'geoLocation', 'geo location') ??
            stationModel(json, true) ??
            objects(json, 'publicKeys', 'public key', measurementPublicKey) ??
            children(json, 'EVSEs', 'EVSEIds', 'EVSEs', evse) ??
            energyMeters(json) ??
            brands(json) ??
            object(json, 'openingTimes', 'opening times', openingTimes) ??
            objects(json, 'images', 'images', image) ??
            stationLists(json) ??
            errorOf(ids(json, 'templateIds', 'template identification', stationTemplateId)) ??
            metadata(json);

        if (error !== undefined) return error;

        const of = `the charging station '${id.text}'`;
        const evses = objectsOf(get(json, 'EVSEs'));
        const operator = id.text.slice(0, 6);

        raise(givenTwice(idsAt(json, 'templateIds', stationTemplateId), `template of ${of}`));

        if (isNegative(optionalDecimal(json, 'maxPower', '')))
            throw thrown(`The maximum power of ${of} must not be negative!`, 'MaxPower');

        for (const item of evses) {
            const evseOf = idOf(item, evseId);
            if (evseOf !== undefined && evseOf.text.slice(0, 6) !== operator)
                throw thrown(`The EVSE '${evseOf.text}' does not belong to the operator '${operator}' of ${of}!`, 'EVSEs');
        }

        raise(powerSumError(json, evses, id.text));
        raise(givenTwice(releasesAt(json), `transparency software release of ${of}`));
        raise(givenTwice(namesAt(json, 'signatureMethods'), `signature method of ${of}`));
        raise(givenTwice(publicKeysAt(json), `public key of ${of}`));
        collection(evses, evseId, 'EVSE', of);

        if (twice(objectsOf(get(json, 'energyMeters')).flatMap(meter => idOf(meter, freeId) ?? [])) !== undefined)
            throw thrown(`An energy meter of ${of} must not be given twice!`, 'EnergyMeters');

        stationListsConstruction(json, of);

        return undefined;
    });

/** A charging station template as `ChargingStationTemplate.TryParse` reads it. */
export const chargingStationTemplate = (json: JSONObject): Checked =>
    caught('a charging station template', () => {
        const id = header(
            json,
            'charging station template identification',
            stationTemplateId,
            'chargingStationTemplate',
            'charging station template',
        );

        if (id instanceof Refused) return id.error;

        const error =
            i18n(json, 'name') ??
            i18n(json, 'description') ??
            text(json, 'dataSource', 'data source') ??
            textError(json, 'chargingTariffId', 'charging tariff identification', tariffId) ??
            text(json, 'physicalReference', 'physical reference') ??
            addressError(json, 'address', 'address') ??
            geoLocationError(json, 'geoLocation', 'geo location') ??
            stationModel(json, false) ??
            brands(json) ??
            object(json, 'openingTimes', 'opening times', openingTimes) ??
            objects(json, 'images', 'images', image) ??
            stationLists(json) ??
            metadata(json);

        if (error !== undefined) return error;

        const of = `the charging station template '${id.text}'`;

        if (isNegative(optionalDecimal(json, 'maxPower', '')))
            throw thrown(`The maximum power of ${of} must not be negative!`, 'MaxPower');

        raise(givenTwice(releasesAt(json), `transparency software release of ${of}`));
        raise(givenTwice(namesAt(json, 'signatureMethods'), `signature method of ${of}`));
        stationListsConstruction(json, of);

        return undefined;
    });

/** What a charging pool and a charging pool template both read, from their time zone on. */
const poolLists = (json: JSONObject): Checked =>
    textError(json, 'timeZone', 'time zone', nonEmpty) ??
    errorOf(ids(json, 'facilities', 'facility', nonEmpty)) ??
    errorOf(ids(json, 'paymentOptions', 'payment option', nonEmpty)) ??
    objects(json, 'authenticationModes', 'authentication mode', authenticationMode) ??
    errorOf(ids(json, 'uiFeatures', 'user interface feature', nonEmpty)) ??
    errorOf(ids(json, 'features', 'charging pool feature', nonEmpty)) ??
    errorOf(idsByName(json, 'locationLanguages', 'location language', [...LANGUAGE_NAMES])) ??
    addressError(json, 'entranceAddress', 'entrance address') ??
    geoLocationError(json, 'entranceLocation', 'entrance location') ??
    addressError(json, 'exitAddress', 'exit address') ??
    geoLocationError(json, 'exitLocation', 'exit location') ??
    i18n(json, 'arrivalInstructions') ??
    errorOf(ids(json, 'parkingRestrictions', 'parking restriction', nonEmpty)) ??
    objects(json, 'relatedLocations', 'related location', relatedLocation) ??
    errorOf(ids(json, 'services', 'location service', nonEmpty)) ??
    i18n(json, 'assistanceServiceDetails') ??
    errorOf(ids(json, 'standards', 'standard', nonEmpty)) ??
    errorOf(ids(json, 'nutsCodes', 'NUTS code', nutsCode));

/** A NUTS code (`NUTSCode.TryParse`): two letters and up to three letters or digits, in upper case. */
const nutsCode = (given: string): string | undefined =>
    /^[A-Z]{2}[A-Z0-9]{0,3}$/u.test(trimmed(given).toUpperCase()) ? trimmed(given).toUpperCase() : undefined;

/** What the constructors of a charging pool and a charging pool template refuse of their lists, from the images on. */
function poolListsConstruction(json: JSONObject, of: string): void {
    const authenticationModes = objectsOf(get(json, 'authenticationModes')).map(mode => ({
        text: asText(mode['type']),
        key: asText(mode['type']),
    }));
    const relatedLocations = objectsOf(get(json, 'relatedLocations')).map(location => ({
        text: '',
        key: canonicalJSON([location['geoLocation'] ?? null, location['name'] ?? null]),
    }));

    raise(givenTwice(imagesAt(json), `image of ${of}`));
    raise(timeZoneError(json, of));
    raise(givenTwice(namesAt(json, 'facilities'), `facility of ${of}`));
    raise(givenTwice(namesAt(json, 'paymentOptions'), `payment option of ${of}`));
    raise(givenTwice(authenticationModes, `authentication mode of ${of}`));
    raise(givenTwice(namesAt(json, 'uiFeatures'), `user interface feature of ${of}`));
    raise(givenTwice(namesAt(json, 'features'), `feature of ${of}`));
    raise(
        givenTwice(
            keyed(idsByNameAt(json, 'locationLanguages'), name => name),
            `language of ${of}`,
        ),
    );
    raise(givenTwice(namesAt(json, 'parkingRestrictions'), `parking restriction of ${of}`));
    raise(givenTwice(relatedLocations, `related location of ${of}`));
    raise(givenTwice(namesAt(json, 'services'), `service of ${of}`));
    raise(givenTwice(namesAt(json, 'standards'), `standard of ${of}`));
    raise(
        givenTwice(
            keyed(
                idsAt(json, 'nutsCodes', freeId).map(code => code.text.toUpperCase()),
                name => name,
            ),
            `NUTS code of ${of}`,
        ),
    );
}

/** The time zone of a charging pool or a charging pool template, if it is none it may have or the pinned database does not know it. */
function timeZoneError(json: JSONObject, of: string): Thrown | undefined {
    const timeZone = get(json, 'timeZone');
    const error = typeof timeZone === 'string' ? unknownTimeZone(trimmed(timeZone), of) : undefined;
    return error === undefined ? undefined : thrown(error, 'TimeZone');
}

const idsByNameAt = (json: JSONObject, property: string): string[] => {
    const value = get(json, property);
    return isArray(value) ? value.filter(item => typeof item === 'string') : [];
};

/** A charging pool as `ChargingPool.TryParse` reads it. */
export const chargingPool = (json: JSONObject): Checked =>
    caught('a charging pool', () => {
        const id = header(json, 'charging pool identification', poolId, 'chargingPool', 'charging pool');

        if (id instanceof Refused) return id.error;

        const error =
            i18n(json, 'name') ??
            i18n(json, 'description') ??
            text(json, 'dataSource', 'data source') ??
            addressError(json, 'address', 'address') ??
            geoLocationError(json, 'geoLocation', 'geo location') ??
            textError(json, 'parkingType', 'parking type', nonEmpty) ??
            textError(json, 'accessibility', 'accessibility', nonEmpty) ??
            textError(json, 'hotline', 'hotline phone number', phoneNumber) ??
            textError(json, 'webPaymentURL', 'web payment URL', url) ??
            dataLicenses(json) ??
            children(json, 'chargingStations', 'chargingStationIds', 'charging stations', chargingStation) ??
            (get(json, 'gridConnectionPoint') !== undefined
                ? `The grid connection point of the charging pool '${id.text}' is embedded in its grid operator: name it by 'gridConnectionPointId'!`
                : undefined) ??
            textError(json, 'gridConnectionPointId', 'grid connection point identification', nonEmpty) ??
            energyMeters(json) ??
            brands(json) ??
            object(json, 'openingTimes', 'opening times', openingTimes) ??
            object(json, 'energyMix', 'energy mix', energyMix) ??
            objects(json, 'images', 'images', image) ??
            poolLists(json) ??
            optionalBoolean(json, 'chargingWhenClosed', 'charging when closed') ??
            errorOf(ids(json, 'templateIds', 'template identification', poolTemplateId)) ??
            metadata(json);

        if (error !== undefined) return error;

        const of = `the charging pool '${id.text}'`;
        const stations = objectsOf(get(json, 'chargingStations'));
        const operator = id.text.slice(0, 6);

        raise(givenTwice(idsAt(json, 'templateIds', poolTemplateId), `template of ${of}`));

        for (const station of stations) {
            const stationOf = idOf(station, stationId);
            if (stationOf !== undefined && stationOf.text.slice(0, 6) !== operator)
                throw thrown(
                    `The charging station '${stationOf.text}' does not belong to the operator '${operator}' of ${of}!`,
                    'ChargingStations',
                );
        }

        collection(stations, stationId, 'charging station', of);

        if (twice(objectsOf(get(json, 'energyMeters')).flatMap(meter => idOf(meter, freeId) ?? [])) !== undefined)
            throw thrown(`An energy meter of ${of} must not be given twice!`, 'EnergyMeters');

        collection(objectsOf(get(json, 'brands')), freeId, 'brand', of);
        poolListsConstruction(json, of);

        return undefined;
    });

/** A charging pool template as `ChargingPoolTemplate.TryParse` reads it. */
export const chargingPoolTemplate = (json: JSONObject): Checked =>
    caught('a charging pool template', () => {
        const id = header(
            json,
            'charging pool template identification',
            poolTemplateId,
            'chargingPoolTemplate',
            'charging pool template',
        );

        if (id instanceof Refused) return id.error;

        const error =
            i18n(json, 'name') ??
            i18n(json, 'description') ??
            text(json, 'dataSource', 'data source') ??
            textError(json, 'chargingTariffId', 'charging tariff identification', tariffId) ??
            addressError(json, 'address', 'address') ??
            geoLocationError(json, 'geoLocation', 'geo location') ??
            textError(json, 'parkingType', 'parking type', nonEmpty) ??
            textError(json, 'accessibility', 'accessibility', nonEmpty) ??
            textError(json, 'hotline', 'hotline phone number', phoneNumber) ??
            textError(json, 'webPaymentURL', 'web payment URL', url) ??
            dataLicenses(json) ??
            textError(json, 'gridConnectionPointId', 'grid connection point identification', nonEmpty) ??
            brands(json) ??
            object(json, 'openingTimes', 'opening times', openingTimes) ??
            object(json, 'energyMix', 'energy mix', energyMix) ??
            objects(json, 'images', 'images', image) ??
            poolLists(json) ??
            optionalBoolean(json, 'chargingWhenClosed', 'charging when closed') ??
            metadata(json);

        if (error !== undefined) return error;

        const of = `the charging pool template '${id.text}'`;

        collection(objectsOf(get(json, 'brands')), freeId, 'brand', of);
        poolListsConstruction(json, of);

        return undefined;
    });
