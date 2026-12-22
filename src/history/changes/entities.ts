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

import { required } from '../../errors.ts';
import { ordinal } from '../../json/canonical.ts';
import { type JSONObject, type JSONArray, get, asText, isObject, type JSONValue, isArray } from '../../json/value.ts';
import { ignoringCase } from '../../network/identifications.ts';
import { operatorId } from '../../network/poiJSON.ts';
import type { Change } from '../changeSet.ts';
import {
    type EmbeddedType,
    NETWORK_ARRAYS,
    PROVIDER_GROUP_TYPES,
    EMBEDDED_TYPES,
    INFRASTRUCTURE_IDS,
    OPERATOR_CHILD_ARRAYS,
} from './catalog.ts';

/** Where an embedded entity is: its party, of which type, the array holding it, and the entity itself. */
export interface EmbeddedFound {
    readonly party: JSONObject;
    readonly partyType: string;
    readonly children: JSONArray;
    readonly child: JSONObject;
}

/** The party embedding an entity of the given type, by its identification as its type compares it. */
export function embeddedOf(content: JSONObject, type: EmbeddedType, entityId: string): EmbeddedFound | undefined {
    const key = type.id(entityId)?.key;

    if (key === undefined) return undefined;

    for (const [partyType, property] of Object.entries(type.owners))
        for (const party of objectsOf(get(content, required(NETWORK_ARRAYS[partyType], partyType)))) {
            const children = get(party, property);
            const child = objectsOf(children).find(item => typeof item['@id'] === 'string' && type.id(item['@id'])?.key === key);
            if (child !== undefined) return { party, partyType, children: children as JSONArray, child };
        }

    return undefined;
}

/**
 * The type of the embedded entity a change changes, if it is one: a group of an e-mobility provider only when an `Add`
 * names one as its parent or one has it, else it is one of a charging station operator (`IsProviderGroupChange`).
 */
export function embeddedTypeOf(content: JSONObject, change: Change): EmbeddedType | undefined {
    const providerGroupType = PROVIDER_GROUP_TYPES[change.entityType];

    if (providerGroupType !== undefined)
        return (
            change.kind === 'Add'
                ? change.parentEntityType === 'EMobilityProvider'
                : embeddedOf(content, providerGroupType, change.entityId) !== undefined
        )
            ? providerGroupType
            : undefined;

    return EMBEDDED_TYPES[change.entityType];
}

/** Identifications of parties and their releases and certificates are compared case-insensitively, as their C# types do. */
export const sameId = (left: string, right: string): boolean => ignoringCase(left) === ignoringCase(right);

/** Inserts an entity into an array of entities in the ordinal order of their identifications. */
export function insertOrdered(array: JSONArray, entity: JSONObject): void {
    const id = asText(entity['@id']);
    const index = array.findIndex(item => isObject(item) && ordinal(asText(item['@id']), id) > 0);
    array.splice(index < 0 ? array.length : index, 0, entity);
}

export const objectsOf = (value: JSONValue | undefined): JSONObject[] => (isArray(value) ? value.filter(isObject) : []);

/** Where an infrastructure entity is: the object, the array holding it, and its parent. */
export interface Found {
    readonly entity: JSONObject;
    readonly container: JSONArray;
    readonly holder: JSONObject;
    readonly property: string;
    readonly parentType: string;
    readonly parentId: string;
}

/**
 * Whether the identification an entity is kept with is the given one, in every spelling its type considers equal, e.g.
 * `DEGEFP1` for `DE*GEF*P1`: a change may name it so (`StoredId` of the C# implementation).
 */
function names(stored: JSONValue | undefined, entityType: string, given: string): boolean {
    if (typeof stored !== 'string') return false;

    if (stored === given) return true;

    const parse = INFRASTRUCTURE_IDS[entityType];
    const left = parse?.(stored);
    const right = parse?.(given);

    return left !== undefined && left.key === right?.key;
}

/** Finds an infrastructure entity within its charging station operator, as a change may name it (`StoredId` and `Find`). */
export function find(operator: JSONObject, entityType: string, entityId: string): Found | undefined {
    const ownId = asText(operator['@id']);
    const childArray = OPERATOR_CHILD_ARRAYS[entityType];

    if (childArray !== undefined) {
        const children = get(operator, childArray);
        for (const child of objectsOf(children))
            if (names(child['@id'], entityType, entityId))
                return {
                    entity: child,
                    container: children as JSONArray,
                    holder: operator,
                    property: childArray,
                    parentType: 'ChargingStationOperator',
                    parentId: ownId,
                };
        return undefined;
    }

    const pools = get(operator, 'chargingPools');

    for (const pool of objectsOf(pools)) {
        if (entityType === 'ChargingPool') {
            if (names(pool['@id'], entityType, entityId))
                return {
                    entity: pool,
                    container: pools as JSONArray,
                    holder: operator,
                    property: 'chargingPools',
                    parentType: 'ChargingStationOperator',
                    parentId: ownId,
                };
            continue;
        }

        const stations = get(pool, 'chargingStations');

        for (const station of objectsOf(stations)) {
            if (entityType === 'ChargingStation') {
                if (names(station['@id'], entityType, entityId))
                    return {
                        entity: station,
                        container: stations as JSONArray,
                        holder: pool,
                        property: 'chargingStations',
                        parentType: 'ChargingPool',
                        parentId: asText(pool['@id']),
                    };
                continue;
            }

            const evses = get(station, 'EVSEs');

            for (const evse of objectsOf(evses))
                if (names(evse['@id'], entityType, entityId))
                    return {
                        entity: evse,
                        container: evses as JSONArray,
                        holder: station,
                        property: 'EVSEs',
                        parentType: 'ChargingStation',
                        parentId: asText(station['@id']),
                    };
        }
    }

    return undefined;
}

/** The charging station operator of the given identification, e.g. `DE*GEF`, as its type compares them. */
export const operatorNamed = (content: JSONObject, id: string): JSONObject | undefined =>
    objectsOf(get(content, 'chargingStationOperators')).find(
        operator => operatorId(asText(operator['@id']))?.key === operatorId(id)?.key,
    );

/**
 * The identification the given operator keeps the named entity with: the operator itself, or one of its infrastructure,
 * in every spelling its type considers equal. Undefined for an entity the operator does not have (`StoredId`).
 */
export function storedId(operator: JSONObject, entityType: string, entityId: string | undefined): string | undefined {
    if (entityId === undefined) return undefined;

    if (entityType === 'ChargingStationOperator') {
        const given = operatorId(entityId);
        return given !== undefined && given.key === operatorId(asText(operator['@id']))?.key
            ? asText(operator['@id'])
            : undefined;
    }

    const found = INFRASTRUCTURE_IDS[entityType] === undefined ? undefined : find(operator, entityType, entityId);

    return found === undefined ? undefined : asText(found.entity['@id']);
}

/** Sets `lastChange` of what embeds a changed entity: its charging station and charging pool, and its operator (`TouchParents`). */
export function touchParents(
    operator: JSONObject,
    parentType: string | undefined,
    parentId: string | undefined,
    lastChange: string,
): void {
    while ((parentType === 'ChargingStation' || parentType === 'ChargingPool') && parentId !== undefined) {
        const parent = find(operator, parentType, parentId);

        if (parent === undefined) break;

        parent.entity['lastChange'] = lastChange;
        parentType = parent.parentType;
        parentId = parent.parentId;
    }

    operator['lastChange'] = lastChange;
}
