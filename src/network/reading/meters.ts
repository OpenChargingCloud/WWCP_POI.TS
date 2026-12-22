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

import { type JSONObject, get, isArray, isObject } from '../../json/value.ts';
import {
    type Checked,
    caught,
    freeId,
    Refused,
    i18n,
    text,
    textError,
    nonEmpty,
    url,
    exactText,
    errorOf,
    ids,
    objects,
    metadata,
    raise,
    givenTwice,
    children,
    type Id,
    evseGroupId,
    evseId,
    stationGroupId,
    stationId,
    poolGroupId,
    poolId,
    tariffGroupId,
    tariffId,
} from '../poiJSON.ts';
import { transparencySoftwareAssignment, measurementPublicKey } from '../poiValues.ts';
import { header, idsAt, releasesAt, namesAt, publicKeysAt } from './common.ts';

// ---------------------------------------------------------------------------------------------------------------------------
// Energy meters and their templates and groups

/** The transparency software status of an energy meter, read by its own loop: an error of one as it is. */
function meterAssignments(json: JSONObject): Checked {
    const value = get(json, 'transparencySoftwareStatus');

    if (value === undefined) return undefined;

    if (!isArray(value)) return 'The transparency software status of an energy meter must be a JSON array!';

    for (const item of value) {
        if (!isObject(item)) return 'A transparency software status must be a JSON object!';
        const error = transparencySoftwareAssignment(item);
        if (error !== undefined) return error;
    }

    return undefined;
}

/** An energy meter as `EnergyMeter.TryParse` reads it, also one of a grid connection point. */
export const energyMeter = (json: JSONObject): Checked =>
    caught('an energy meter', () => {
        const id = header(json, 'energy meter identification', freeId, 'energyMeter', 'energy meter');

        if (id instanceof Refused) return id.error;

        const error =
            i18n(json, 'name') ??
            i18n(json, 'description') ??
            text(json, 'dataSource', 'data source') ??
            textError(json, 'role', 'energy meter role', nonEmpty) ??
            textError(json, 'manufacturerId', 'manufacturer identification', nonEmpty) ??
            textError(json, 'modelId', 'model identification', nonEmpty) ??
            textError(json, 'modelURL', 'model URL', url) ??
            textError(json, 'serialNumber', 'serial number', exactText) ??
            textError(json, 'hardwareRevision', 'hardware revision', exactText) ??
            textError(json, 'firmwareVersion', 'firmware version', exactText) ??
            errorOf(ids(json, 'signatureMethods', 'signature method', nonEmpty)) ??
            objects(json, 'publicKeys', 'public key', measurementPublicKey) ??
            errorOf(ids(json, 'certificateIds', 'certificate identification', freeId)) ??
            meterAssignments(json) ??
            errorOf(ids(json, 'templateIds', 'template identification', freeId)) ??
            metadata(json);

        if (error !== undefined) return error;

        const of = `the energy meter '${id.text}'`;

        raise(givenTwice(idsAt(json, 'templateIds', freeId), `template of ${of}`));
        raise(givenTwice(releasesAt(json), `transparency software release of ${of}`));
        raise(givenTwice(namesAt(json, 'signatureMethods'), `signature method of ${of}`));
        raise(givenTwice(publicKeysAt(json), `public key of ${of}`));
        raise(givenTwice(idsAt(json, 'certificateIds', freeId), `certificate of ${of}`));

        return undefined;
    });

/** The energy meter an EVSE or a grid connection point embeds (`EnergyMeter.TryParseOne`). */
export function embeddedEnergyMeter(json: JSONObject): Checked {
    const value = get(json, 'energyMeter');
    if (value === undefined) return undefined;
    return isObject(value) ? energyMeter(value) : 'The energy meter must be a JSON object!';
}

/** The energy meters of a charging pool or a charging station. */
export const energyMeters = (json: JSONObject): Checked =>
    children(json, 'energyMeters', 'energyMeterIds', 'energy meters', energyMeter);

/** An energy meter template as `EnergyMeterTemplate.TryParse` reads it. */
export const energyMeterTemplate = (json: JSONObject): Checked =>
    caught('an energy meter template', () => {
        const id = header(json, 'energy meter template identification', freeId, 'energyMeterTemplate', 'energy meter template');

        if (id instanceof Refused) return id.error;

        const error =
            i18n(json, 'name') ??
            i18n(json, 'description') ??
            text(json, 'dataSource', 'data source') ??
            textError(json, 'role', 'energy meter role', nonEmpty) ??
            textError(json, 'manufacturerId', 'manufacturer identification', nonEmpty) ??
            textError(json, 'modelId', 'model identification', nonEmpty) ??
            textError(json, 'modelURL', 'model URL', url) ??
            textError(json, 'hardwareRevision', 'hardware revision', exactText) ??
            textError(json, 'firmwareVersion', 'firmware version', exactText) ??
            objects(json, 'transparencySoftwareStatus', 'transparency software status', transparencySoftwareAssignment) ??
            errorOf(ids(json, 'signatureMethods', 'signature method', nonEmpty)) ??
            errorOf(ids(json, 'certificateIds', 'certificate identification', freeId)) ??
            metadata(json);

        if (error !== undefined) return error;

        const of = `the energy meter template '${id.text}'`;

        raise(givenTwice(releasesAt(json), `transparency software release of ${of}`));
        raise(givenTwice(namesAt(json, 'signatureMethods'), `signature method of ${of}`));
        raise(givenTwice(idsAt(json, 'certificateIds', freeId), `certificate of ${of}`));

        return undefined;
    });

/** The groups of members, `EVSEGroup`, `ChargingStationGroup`, `ChargingPoolGroup`, `EnergyMeterGroup` and `ChargingTariffGroup`. */
interface GroupKind {
    readonly what: string;
    readonly article: string;
    readonly kind: string;
    readonly id: (text: string) => Id | undefined;
    readonly members: string;
    readonly member: (text: string) => Id | undefined;
}

export const EVSE_GROUP: GroupKind = {
    what: 'EVSE group',
    article: 'an',
    kind: 'evseGroup',
    id: evseGroupId,
    members: 'EVSEIds',
    member: evseId,
};

export const CHARGING_STATION_GROUP: GroupKind = {
    what: 'charging station group',
    article: 'a',
    kind: 'chargingStationGroup',
    id: stationGroupId,
    members: 'chargingStationIds',
    member: stationId,
};

export const CHARGING_POOL_GROUP: GroupKind = {
    what: 'charging pool group',
    article: 'a',
    kind: 'chargingPoolGroup',
    id: poolGroupId,
    members: 'chargingPoolIds',
    member: poolId,
};

const ENERGY_METER_GROUP: GroupKind = {
    what: 'energy meter group',
    article: 'an',
    kind: 'energyMeterGroup',
    id: freeId,
    members: 'energyMeterIds',
    member: freeId,
};

export const CHARGING_TARIFF_GROUP: GroupKind = {
    what: 'charging tariff group',
    article: 'a',
    kind: 'chargingTariffGroup',
    id: tariffGroupId,
    members: 'chargingTariffIds',
    member: tariffId,
};

/** A group of the given kind, as its TryParse reads it: its members each once. */
export const group =
    (kind: GroupKind) =>
    (json: JSONObject): Checked =>
        caught(`${kind.article} ${kind.what}`, () => {
            const id = header(json, `${kind.what} identification`, kind.id, kind.kind, kind.what);

            if (id instanceof Refused) return id.error;

            const error =
                i18n(json, 'name') ??
                i18n(json, 'description') ??
                text(json, 'dataSource', 'data source') ??
                errorOf(ids(json, kind.members, 'member identification', kind.member)) ??
                metadata(json);

            if (error !== undefined) return error;

            raise(givenTwice(idsAt(json, kind.members, kind.member), `member of the ${kind.what} '${id.text}'`));

            return undefined;
        });

/** The groups of EVSEs, charging stations and charging pools of a charging station operator or an e-mobility provider. */
export const evseGroup = group(EVSE_GROUP);

export const chargingStationGroup = group(CHARGING_STATION_GROUP);

export const chargingPoolGroup = group(CHARGING_POOL_GROUP);

export const memberGroups = (json: JSONObject): Checked =>
    children(json, 'EVSEGroups', 'EVSEGroupIds', 'EVSEGroups', evseGroup) ??
    children(json, 'chargingStationGroups', 'chargingStationGroupIds', 'ChargingStationGroups', chargingStationGroup) ??
    children(json, 'chargingPoolGroups', 'chargingPoolGroupIds', 'ChargingPoolGroups', chargingPoolGroup);

/** The energy meter templates and groups of a charging station operator or a grid operator. */
export const energyMeterTemplates = (json: JSONObject): Checked =>
    children(json, 'energyMeterTemplates', 'energyMeterTemplateIds', 'energy meter templates', energyMeterTemplate);

export const energyMeterGroups = (json: JSONObject): Checked =>
    children(json, 'energyMeterGroups', 'energyMeterGroupIds', 'energy meter groups', group(ENERGY_METER_GROUP));
