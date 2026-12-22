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

import { type JSONObject, get, isArray, isObject, type JSONValue } from '../../json/value.ts';
import { type Id, idOf, freeId, operatorId } from '../poiJSON.ts';
import { trimmed } from '../versionTexts.ts';
import { indexes, type Network } from './scope.ts';

// ---------------------------------------------------------------------------------------------------------------------------
// Entities as the collections of WWCP_POI hold them
export const objectsAt = (json: JSONObject, property: string): JSONObject[] => {
    const value = get(json, property);
    return isArray(value) ? value.filter(isObject) : [];
};

export const ordinalText = (left: string, right: string): number => (left < right ? -1 : left > right ? 1 : 0);

/**
 * The entities of the given property in the ordinal order of their identifications, as their POICollection holds them;
 * once per holder, property and parser while the network or an operator is checked.
 */
export function sortedAt(json: JSONObject, property: string, parser: (text: string) => Id | undefined): readonly JSONObject[] {
    const ofHolder =
        indexes().sorted.get(json) ?? new Map<(text: string) => Id | undefined, Map<string, readonly JSONObject[]>>();
    const ofParser = ofHolder.get(parser) ?? new Map<string, readonly JSONObject[]>();
    const known = ofParser.get(property);

    if (known !== undefined) return known;

    const sorted = objectsAt(json, property)
        .map(entity => ({ entity, id: idOf(entity, parser)?.text ?? '' }))
        .sort((left, right) => ordinalText(left.id, right.id))
        .map(item => item.entity);

    ofParser.set(property, sorted);
    ofHolder.set(parser, ofParser);
    indexes().sorted.set(json, ofHolder);

    return sorted;
}

/** The identification of an entity of the given kind, as its type reads it. */
export const textOf = (entity: JSONObject, parser: (text: string) => Id | undefined = freeId): string =>
    idOf(entity, parser)?.text ?? '';

export const keyOf = (entity: JSONObject, parser: (text: string) => Id | undefined = freeId): string =>
    idOf(entity, parser)?.key ?? '';

/** Identifications in the ordinal order of their texts, as `POIJSON.OrderedIds` keeps them. */
export const ordered = (ids: readonly Id[]): Id[] => [...ids].sort((left, right) => ordinalText(left.text, right.text));

/** The first entity of the given ones whose identification one before has: the later one, as a POICollection names it. */
export function laterTwice(entities: readonly JSONObject[], parser: (text: string) => Id | undefined): string | undefined {
    const seen = new Set<string>();
    for (const entity of entities) {
        const id = idOf(entity, parser);
        if (id === undefined) continue;
        if (seen.has(id.key)) return id.text;
        seen.add(id.key);
    }
    return undefined;
}

/** An optional text of an entity, trimmed as its type reads it; undefined for none. */
export const trimmedAt = (json: JSONObject, property: string): string | undefined => {
    const value = get(json, property);
    return typeof value === 'string' && trimmed(value) !== '' ? trimmed(value) : undefined;
};

/** A hardware revision or a firmware version, as it is. */
export const versionAt = (json: JSONObject, property: string): string | undefined => {
    const value = get(json, property);
    return typeof value === 'string' ? value : undefined;
};

/** The texts of an array of the given property. */
export const textsAt = (json: JSONObject, property: string): string[] => {
    const value = get(json, property);
    return isArray(value) ? value.filter(item => typeof item === 'string') : [];
};

export const isGiven = (value: JSONValue | undefined): value is JSONValue => value !== undefined && value !== null;

/** The parties another network resolves references with, e.g. the version before a change set: who is named. */
export interface Named {
    readonly manufacturers: readonly JSONObject[];
    readonly gridOperators: readonly JSONObject[];
    readonly operators: readonly JSONObject[];
    readonly parkingOperators: readonly JSONObject[];
    readonly releases: ReadonlySet<string>;
    readonly certificates: ReadonlyMap<string, JSONObject>;
    readonly meterManufacturers: readonly JSONObject[];
}

export function networkOf(content: JSONObject): Network {
    return {
        operators: sortedAt(content, 'chargingStationOperators', operatorId),
        manufacturers: sortedAt(content, 'chargingStationManufacturers', freeId),
        providers: sortedAt(content, 'eMobilityProviders', freeId),
        gridOperators: sortedAt(content, 'gridOperators', operatorId),
        parkingOperators: sortedAt(content, 'parkingOperators', freeId),
        softwareManufacturers: sortedAt(content, 'transparencySoftwareManufacturers', freeId),
        bodies: sortedAt(content, 'conformityAssessmentBodies', freeId),
        laboratories: sortedAt(content, 'calibrationLaboratories', freeId),
        meterManufacturers: sortedAt(content, 'energyMeterManufacturers', freeId),
    };
}

/** The releases of the given manufacturers, by their keys. */
const releasesOf = (network: Network): Set<string> =>
    new Set(
        network.softwareManufacturers.flatMap(manufacturer =>
            sortedAt(manufacturer, 'transparencySoftware', freeId).map(release => keyOf(release)),
        ),
    );

/** The certificates of the given bodies by their keys, the first of each, in the order of the bodies and their certificates. */
function certificatesOf(network: Network): Map<string, JSONObject> {
    const certificates = new Map<string, JSONObject>();
    for (const body of network.bodies)
        for (const certificate of sortedAt(body, 'certificates', freeId))
            if (!certificates.has(keyOf(certificate))) certificates.set(keyOf(certificate), certificate);
    return certificates;
}

export const namedBy = (network: Network): Named => ({
    manufacturers: network.manufacturers,
    gridOperators: network.gridOperators,
    operators: network.operators,
    parkingOperators: network.parkingOperators,
    releases: releasesOf(network),
    certificates: certificatesOf(network),
    meterManufacturers: network.meterManufacturers,
});

/** The first entity of the given ones of the given key, by the given property of identifications. */
export const entityOf = (
    entities: readonly JSONObject[],
    key: string | undefined,
    parser: (text: string) => Id | undefined = freeId,
): JSONObject | undefined => (key === undefined ? undefined : entities.find(entity => keyOf(entity, parser) === key));

/** A model of a manufacturer: of charging stations or of energy meters. */
export interface Model {
    readonly manufacturer: JSONObject;
    readonly model: JSONObject | undefined;
}
