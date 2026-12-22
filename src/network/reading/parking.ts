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
import type { JSONObject } from '../../json/value.ts';
import {
    type Checked,
    caught,
    freeId,
    Refused,
    i18n,
    text,
    textError,
    nonEmpty,
    errorOf,
    ids,
    stationId,
    caseId,
    objects,
    nonNegative,
    first,
    metadata,
    raise,
    givenTwice,
    thrown,
    enumeration,
    optionalBoolean,
    object,
    optionalDecimal,
    withoutTimestamps,
} from '../poiJSON.ts';
import { geoLocationError, image, addressError, openingTimes } from '../poiValues.ts';
import { header, idsAt, namesAt, notPositive, imagesAt } from './common.ts';

// ---------------------------------------------------------------------------------------------------------------------------
// Parking

/** A parking space, of a parking operator or of a charging station operator, as `ParkingSpace.TryParse` reads it. */
export const parkingSpace = (json: JSONObject): Checked =>
    caught('a parking space', () => {
        const id = header(json, 'parking space identification', freeId, 'parkingSpace', 'parking space');

        if (id instanceof Refused) return id.error;

        const dimensions = ['maxVehicleHeight', 'maxVehicleLength', 'maxVehicleWidth', 'length', 'width'];

        const error =
            i18n(json, 'name') ??
            i18n(json, 'description') ??
            text(json, 'dataSource', 'data source') ??
            geoLocationError(json, 'geoLocation', 'geo location') ??
            textError(json, 'parkingGarageId', 'parking garage identification', nonEmpty) ??
            errorOf(ids(json, 'parkingSensorIds', 'parking sensor identification', freeId)) ??
            errorOf(ids(json, 'chargingStationIds', 'charging station identification', stationId)) ??
            errorOf(ids(json, 'parkingProductIds', 'parking product identification', caseId)) ??
            errorOf(ids(json, 'parkingRestrictions', 'parking restriction', nonEmpty)) ??
            errorOf(ids(json, 'euVehicleCategories', 'EU vehicle category', nonEmpty)) ??
            text(json, 'physicalReference', 'physical reference') ??
            text(json, 'apdsReference', 'APDS reference') ??
            errorOf(ids(json, 'vehicleTypes', 'vehicle type', nonEmpty)) ??
            errorOf(ids(json, 'standards', 'standard', nonEmpty)) ??
            objects(json, 'images', 'images', image) ??
            errorOf(nonNegative(json, 'timeLimit', 'time limit')) ??
            errorOf(nonNegative(json, 'maxVehicleWeight', 'maximum vehicle weight')) ??
            first(...dimensions.map(property => (): Checked => errorOf(nonNegative(json, property, property)))) ??
            parkingEnums(json) ??
            parkingFlags(json) ??
            errorOf(ids(json, 'templateIds', 'template identification', freeId)) ??
            metadata(json);

        if (error !== undefined) return error;

        const of = `the parking space '${id.text}'`;

        raise(givenTwice(idsAt(json, 'templateIds', freeId), `template of ${of}`));
        raise(givenTwice(idsAt(json, 'parkingSensorIds', freeId), `parking sensor of ${of}`));
        raise(givenTwice(idsAt(json, 'chargingStationIds', stationId), `charging station of ${of}`));
        raise(givenTwice(idsAt(json, 'parkingProductIds', caseId), `parking product of ${of}`));
        raise(givenTwice(namesAt(json, 'parkingRestrictions'), `parking restriction of ${of}`));
        raise(givenTwice(namesAt(json, 'euVehicleCategories'), `EU vehicle category of ${of}`));

        if (notPositive(json, 'maxVehicleWeight'))
            throw thrown(`The maximum vehicle weight of ${of} must be positive!`, 'MaxVehicleWeight');

        for (const property of dimensions)
            if (notPositive(json, property))
                throw thrown(`The ${property} of ${of} must be positive!`, property.charAt(0).toUpperCase() + property.slice(1));

        raise(givenTwice(namesAt(json, 'vehicleTypes'), `vehicle type of ${of}`));
        raise(givenTwice(namesAt(json, 'standards'), `standard of ${of}`));
        raise(givenTwice(imagesAt(json), `image of ${of}`));

        return undefined;
    });

const parkingEnums = (json: JSONObject): Checked =>
    enumeration(json, 'evsePosition', 'evsePosition', ['LEFT', 'RIGHT', 'CENTER']) ??
    enumeration(json, 'direction', 'direction', ['PARALLEL', 'PERPENDICULAR', 'ANGLE']) ??
    enumeration(json, 'surface', 'surface', ['ASPHALT', 'CONCRETE', 'TILES', 'GRAVEL', 'GRASS', 'SOIL']) ??
    enumeration(json, 'slope', 'slope', ['FLAT', 'SLOPED', 'STEEPLY_SLOPED']);

const parkingFlags = (json: JSONObject): Checked =>
    first(
        ...[
            'restrictedToVehicleTypes',
            'driveThrough',
            'reservationRequired',
            'roofed',
            'illuminated',
            'refrigerationOutlet',
            'dangerousGoodsAllowed',
            'protectedArea',
        ].map(property => () => optionalBoolean(json, property, property)),
    );

/** A parking space template as `ParkingSpaceTemplate.TryParse` reads it. */
export const parkingSpaceTemplate = (json: JSONObject): Checked =>
    caught('a parking space template', () => {
        const id = header(
            json,
            'parking space template identification',
            freeId,
            'parkingSpaceTemplate',
            'parking space template',
        );

        if (id instanceof Refused) return id.error;

        const dimensions = ['maxVehicleHeight', 'maxVehicleLength', 'maxVehicleWidth', 'length', 'width'];

        const error =
            i18n(json, 'name') ??
            i18n(json, 'description') ??
            text(json, 'dataSource', 'data source') ??
            errorOf(ids(json, 'parkingProductIds', 'parking product identification', caseId)) ??
            geoLocationError(json, 'geoLocation', 'geo location') ??
            textError(json, 'parkingGarageId', 'parking garage identification', nonEmpty) ??
            errorOf(ids(json, 'parkingSensorIds', 'parking sensor identification', freeId)) ??
            errorOf(ids(json, 'chargingStationIds', 'charging station identification', stationId)) ??
            errorOf(ids(json, 'parkingRestrictions', 'parking restriction', nonEmpty)) ??
            errorOf(ids(json, 'euVehicleCategories', 'EU vehicle category', nonEmpty)) ??
            text(json, 'physicalReference', 'physical reference') ??
            errorOf(ids(json, 'vehicleTypes', 'vehicle type', nonEmpty)) ??
            errorOf(ids(json, 'standards', 'standard', nonEmpty)) ??
            objects(json, 'images', 'images', image) ??
            errorOf(nonNegative(json, 'timeLimit', 'time limit')) ??
            errorOf(nonNegative(json, 'maxVehicleWeight', 'maximum vehicle weight')) ??
            first(...dimensions.map(property => (): Checked => errorOf(nonNegative(json, property, property)))) ??
            parkingEnums(json) ??
            parkingFlags(json) ??
            metadata(json);

        if (error !== undefined) return error;

        const of = `the parking space template '${id.text}'`;

        if (['maxVehicleWeight', ...dimensions].some(property => notPositive(json, property)))
            throw thrown(`The vehicle limits and dimensions of ${of} must be positive!`);

        raise(givenTwice(idsAt(json, 'parkingProductIds', caseId), `parking product of ${of}`));
        raise(givenTwice(idsAt(json, 'parkingSensorIds', freeId), `parking sensor of ${of}`));
        raise(givenTwice(idsAt(json, 'chargingStationIds', stationId), `charging station of ${of}`));
        raise(givenTwice(namesAt(json, 'parkingRestrictions'), `parking restriction of ${of}`));
        raise(givenTwice(namesAt(json, 'euVehicleCategories'), `EU vehicle category of ${of}`));
        raise(givenTwice(namesAt(json, 'vehicleTypes'), `vehicle type of ${of}`));
        raise(givenTwice(namesAt(json, 'standards'), `standard of ${of}`));
        raise(givenTwice(imagesAt(json), `image of ${of}`));

        return undefined;
    });

/** A parking garage as `ParkingGarage.TryParse` reads it. */
export const parkingGarage = (json: JSONObject): Checked =>
    caught('a parking garage', () => {
        const id = header(json, 'parking garage identification', freeId, 'parkingGarage', 'parking garage');

        if (id instanceof Refused) return id.error;

        const error =
            i18n(json, 'name') ??
            i18n(json, 'description') ??
            text(json, 'dataSource', 'data source') ??
            addressError(json, 'address', 'address') ??
            geoLocationError(json, 'geoLocation', 'geo location') ??
            errorOf(ids(json, 'chargingStationIds', 'charging station identification', stationId)) ??
            object(json, 'openingTimes', 'opening times', openingTimes) ??
            objects(json, 'images', 'images', image) ??
            errorOf(ids(json, 'parkingProductIds', 'parking product identification', caseId)) ??
            metadata(json);

        if (error !== undefined) return error;

        const of = `the parking garage '${id.text}'`;

        raise(givenTwice(idsAt(json, 'chargingStationIds', stationId), `charging station of ${of}`));
        raise(givenTwice(imagesAt(json), `image of ${of}`));
        raise(givenTwice(idsAt(json, 'parkingProductIds', caseId), `parking product of ${of}`));

        return undefined;
    });

/** A parking sensor as `ParkingSensor.TryParse` reads it. */
export const parkingSensor = (json: JSONObject): Checked =>
    caught('a parking sensor', () => {
        const id = header(json, 'parking sensor identification', freeId, 'parkingSensor', 'parking sensor');

        if (id instanceof Refused) return id.error;

        const error =
            i18n(json, 'name') ??
            i18n(json, 'description') ??
            text(json, 'dataSource', 'data source') ??
            geoLocationError(json, 'geoLocation', 'geo location') ??
            errorOf(ids(json, 'chargingStationIds', 'charging station identification', stationId)) ??
            metadata(json);

        if (error !== undefined) return error;

        raise(givenTwice(idsAt(json, 'chargingStationIds', stationId), `charging station of the parking sensor '${id.text}'`));

        return undefined;
    });

/** A parking space group as `ParkingSpaceGroup.TryParse` reads it. */
export const parkingSpaceGroup = (json: JSONObject): Checked =>
    caught('a parking space group', () => {
        const id = header(json, 'parking space group identification', freeId, 'parkingSpaceGroup', 'parking space group');

        if (id instanceof Refused) return id.error;

        const error =
            i18n(json, 'name') ??
            i18n(json, 'description') ??
            text(json, 'dataSource', 'data source') ??
            errorOf(ids(json, 'parkingSpaceIds', 'member identification', freeId)) ??
            metadata(json);

        if (error !== undefined) return error;

        raise(givenTwice(idsAt(json, 'parkingSpaceIds', freeId), `member of the parking space group '${id.text}'`));

        return undefined;
    });

/** A parking product as `ParkingProduct.TryParse` reads it: its durations, in seconds. */
export const parkingProduct = (json: JSONObject): Checked =>
    caught('a parking product', () => {
        const id = header(json, 'parking product identification', caseId, 'parkingProduct', 'parking product');

        if (id instanceof Refused) return id.error;

        const minDuration = optionalDecimal(json, 'minDuration', 'minimum duration');
        const stopAfter = optionalDecimal(json, 'stopParkingAfterTime', 'stop parking after time');

        const error =
            i18n(json, 'name') ??
            i18n(json, 'description') ??
            errorOf(minDuration) ??
            errorOf(stopAfter) ??
            withoutTimestamps(json);

        if (error !== undefined) return error;

        // In ticks of 100 ns, truncated toward zero.
        const ticks = (value: Decimal | undefined | Refused): bigint | undefined =>
            value instanceof Decimal ? (value.mantissa * 10_000_000n) / 10n ** BigInt(value.scale) : undefined;

        const [min, stop] = [ticks(minDuration), ticks(stopAfter)];

        if ((min !== undefined && min < 0n) || (stop !== undefined && stop < 0n))
            throw thrown(`The durations of the parking product '${id.text}' must not be negative!`);

        if (min !== undefined && stop !== undefined && min > stop)
            throw thrown(`The minimum duration of the parking product '${id.text}' must not exceed its stopParkingAfterTime!`);

        return undefined;
    });
