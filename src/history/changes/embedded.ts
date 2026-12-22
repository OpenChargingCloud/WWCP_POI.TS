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

import { withArticle } from '../../common.ts';
import { POIError, required } from '../../errors.ts';
import { type JSONObject, asText, get, isObject, set, isArray, unset, type JSONArray } from '../../json/value.ts';
import type { Change } from '../changeSet.ts';
import { type EmbeddedType, EMBEDDED_TYPES, type EnergyMeterChildType, ENERGY_METER_CHILD_TYPES } from './catalog.ts';
import { embeddedOf, sameId, type EmbeddedFound, insertOrdered, objectsOf } from './entities.ts';
import { partyNamed } from './parties.ts';
import {
    type HeldChecks,
    type Changed,
    resolveElementChange,
    checkOldValue,
    applyProperty,
    entityToAdd,
    asGiven,
} from './properties.ts';

/**
 * Applies a change of an entity a party embeds (`EMBEDDED_TYPES`): added to the party an `Add` names as its parent, changed
 * and removed in the one embedding it, found by its identification as its type compares it, with its timestamps where it
 * has them; the party changes with it.
 */
export function applyEmbeddedChange(
    heldChecks: HeldChecks,
    content: JSONObject,
    change: Change,
    index: number,
    createdAt: string,
    type: EmbeddedType,
): Changed {
    const id = type.id(change.entityId);

    if (id === undefined) throw new POIError(`Change ${index}: invalid ${type.what} identification '${change.entityId}'!`);

    // A grid connection point named by its identification as read, every other entity as the change names it.
    const gridPoint = type === EMBEDDED_TYPES['GridConnectionPoint'];
    const what = `${type.what} '${gridPoint ? id.text : change.entityId}'`;
    const found = embeddedOf(content, type, change.entityId);
    let party: JSONObject;
    let partyType: string;
    let property: string;

    if (change.kind === 'Add') {
        if (found !== undefined)
            throw new POIError(
                gridPoint
                    ? `Change ${index}: the ${what} already exists, at the grid operator '${asText(found.party['@id'])}'!`
                    : `Change ${index}: the ${what} already exists!`,
            );

        const parentProperty = change.parentEntityType === undefined ? undefined : type.owners[change.parentEntityType];
        const parent =
            change.parentEntityType === undefined || parentProperty === undefined
                ? undefined
                : partyNamed(content, change.parentEntityType, change.parentEntityId);

        if (parent === undefined || parentProperty === undefined || change.parentEntityType === undefined)
            throw new POIError(
                `Change ${index}: the ${what} to add needs its ${type.addNeeds(change.parentEntityType)}, an existing one!`,
            );

        party = parent;
        partyType = change.parentEntityType;
        property = parentProperty;
    } else {
        if (found === undefined) throw new POIError(`Change ${index}: the ${what} does not exist!`);

        if (
            change.parentEntityType !== undefined &&
            (change.parentEntityType !== found.partyType ||
                change.parentEntityId === undefined ||
                !sameId(change.parentEntityId, asText(found.party['@id'])))
        )
            throw new POIError(
                `Change ${index}: the ${what} belongs to ${found.partyType} '${asText(found.party['@id'])}', not to ${change.parentEntityType} '${change.parentEntityId ?? ''}'!`,
            );

        party = found.party;
        partyType = found.partyType;
        property = required(type.owners[found.partyType], found.partyType);
    }

    // An element change is applied as the change of the property it amounts to.
    change = resolveElementChange(change, found?.child, what, index);

    const isProperty = change.kind === 'UpdateProperty' || change.kind === 'RemoveProperty';
    const existing = (): EmbeddedFound => required(found, `Change ${index}: the ${what} does not exist!`);

    checkOldValue(change, isProperty ? get(existing().child, change.propertyName ?? '') : found?.child, index, what);

    switch (change.kind) {
        case 'UpdateProperty':
        case 'RemoveProperty':
            if (!type.changeable.includes(change.propertyName ?? ''))
                throw new POIError(
                    `Change ${index}: the property '${change.propertyName ?? ''}' of ${withArticle(type.what, false)} can not be changed!`,
                );
            applyProperty(heldChecks, existing().child, change, index, what, type.timestamps ? createdAt : undefined);
            break;

        case 'Add': {
            // Of the identification the change names: a grid connection point of one its type reads alike.
            const given = change.newValue;

            if (
                !isObject(given) ||
                typeof given['@id'] !== 'string' ||
                (gridPoint ? type.id(given['@id'])?.key !== id.key : given['@id'] !== change.entityId)
            )
                throw new POIError(
                    `Change ${index}: the ${type.what} to add must be a JSON object with the identification '${gridPoint ? id.text : change.entityId}'!`,
                );

            const added = type.timestamps
                ? entityToAdd(heldChecks, change, index, what, createdAt)
                : (asGiven(heldChecks, given, undefined, change, index, what) as JSONObject);
            const children = get(party, property);

            if (children === undefined) set(party, property, [added]);
            else if (isArray(children)) insertOrdered(children, added);
            else throw new POIError(`Change ${index}: '${property}' of '${asText(party['@id'])}' is no array!`);

            break;
        }

        case 'Remove': {
            const { children, child } = existing();
            children.splice(children.indexOf(child), 1);
            if (children.length === 0) unset(party, property);
            break;
        }

        default:
            throw new POIError(
                `Change ${index}: ${change.kind} of ${withArticle(type.what, false)} is not supported by this library yet!`,
            );
    }

    // The party embedding it changed with it, at the time of the change set.
    party['lastChange'] = createdAt;

    return { type: partyType, json: party };
}

/** The party embedding an energy meter template or group: a charging station operator, or else a grid operator. */
export function energyMeterChildOf(
    content: JSONObject,
    type: EnergyMeterChildType,
    childId: string,
): { party: JSONObject; partyType: string; children: JSONArray; child: JSONObject } | undefined {
    for (const [partyType, parties] of [
        ['ChargingStationOperator', 'chargingStationOperators'],
        ['GridOperator', 'gridOperators'],
    ] as const)
        for (const party of objectsOf(get(content, parties))) {
            const children = get(party, type.property);
            const child = objectsOf(children).find(item => typeof item['@id'] === 'string' && sameId(item['@id'], childId));
            if (child !== undefined) return { party, partyType, children: children as JSONArray, child };
        }

    return undefined;
}

/**
 * Applies a change of an energy meter template or group: added to the charging station operator or grid operator an `Add`
 * names as its parent, changed and removed in the one embedding it, with its timestamps; the party changes with it.
 */
export function applyEnergyMeterChildChange(
    heldChecks: HeldChecks,
    content: JSONObject,
    change: Change,
    index: number,
    createdAt: string,
): Changed {
    const type = required(
        ENERGY_METER_CHILD_TYPES[change.entityType],
        `Change ${index}: ${change.entityType} is no energy meter template or group!`,
    );
    const what = `${type.what} '${change.entityId}'`;
    const found = energyMeterChildOf(content, type, change.entityId);
    let party: JSONObject;
    let partyType: string;

    if (change.kind === 'Add') {
        if (found !== undefined) throw new POIError(`Change ${index}: the ${what} already exists!`);

        const parent =
            change.parentEntityType === 'ChargingStationOperator' || change.parentEntityType === 'GridOperator'
                ? partyNamed(content, change.parentEntityType, change.parentEntityId)
                : undefined;

        if (parent === undefined || change.parentEntityType === undefined)
            throw new POIError(
                `Change ${index}: the ${what} to add needs its ChargingStationOperator or GridOperator, an existing one!`,
            );

        party = parent;
        partyType = change.parentEntityType;
    } else {
        if (found === undefined) throw new POIError(`Change ${index}: the ${what} does not exist!`);

        if (
            change.parentEntityType !== undefined &&
            (change.parentEntityType !== found.partyType ||
                change.parentEntityId === undefined ||
                !sameId(change.parentEntityId, asText(found.party['@id'])))
        )
            throw new POIError(
                `Change ${index}: the ${what} belongs to ${found.partyType} '${asText(found.party['@id'])}', not to ${change.parentEntityType} '${change.parentEntityId ?? ''}'!`,
            );

        party = found.party;
        partyType = found.partyType;
    }

    // An element change is applied as the change of the property it amounts to.
    change = resolveElementChange(change, found?.child, what, index);

    const isProperty = change.kind === 'UpdateProperty' || change.kind === 'RemoveProperty';
    const existing = (): { children: JSONArray; child: JSONObject } =>
        required(found, `Change ${index}: the ${what} does not exist!`);

    checkOldValue(change, isProperty ? get(existing().child, change.propertyName ?? '') : found?.child, index, what);

    switch (change.kind) {
        case 'UpdateProperty':
        case 'RemoveProperty':
            if (!type.changeable.includes(change.propertyName ?? ''))
                throw new POIError(
                    `Change ${index}: the property '${change.propertyName ?? ''}' of ${withArticle(type.what, false)} can not be changed!`,
                );
            applyProperty(heldChecks, existing().child, change, index, what, createdAt);
            break;

        case 'Add': {
            const added = entityToAdd(heldChecks, change, index, what, createdAt);
            const children = get(party, type.property);

            if (children === undefined) set(party, type.property, [added]);
            else if (isArray(children)) insertOrdered(children, added);
            else throw new POIError(`Change ${index}: '${type.property}' of '${asText(party['@id'])}' is no array!`);

            break;
        }

        case 'Remove': {
            const { children, child } = existing();
            children.splice(children.indexOf(child), 1);
            if (children.length === 0) unset(party, type.property);
            break;
        }

        default:
            throw new POIError(
                `Change ${index}: ${change.kind} of ${withArticle(type.what, false)} is not supported by this library yet!`,
            );
    }

    // The party embedding it changed with it, at the time of the change set.
    party['lastChange'] = createdAt;

    return { type: partyType, json: party };
}
