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
import { type JSONObject, get, asText, set, isArray, unset } from '../../json/value.ts';
import type { Change } from '../changeSet.ts';
import { INFRASTRUCTURE, operatorIdOf, INFRASTRUCTURE_IDS, OPERATOR_CHILD_ARRAYS } from './catalog.ts';
import { operatorNamed, find, storedId, type Found, insertOrdered, touchParents } from './entities.ts';
import { type HeldChecks, type Changed, resolveElementChange, checkOldValue, applyProperty, entityToAdd } from './properties.ts';

export function applyInfrastructureChange(
    heldChecks: HeldChecks,
    content: JSONObject,
    change: Change,
    index: number,
    createdAt: string,
): Changed {
    // Named as WWCP_POI3 names it, e.g. "the charging pool 'DE*GEF*P1'" (`Describe`).
    const description = INFRASTRUCTURE[change.entityType]?.what ?? change.entityType;
    const what = `${description} '${change.entityId}'`;

    // The operator its identification names, in every spelling its type reads, e.g. DE*GEF of DEGEFP1.
    const ownerId = operatorIdOf(change.entityType, change.entityId);

    if (ownerId === undefined) throw new POIError(`Change ${index}: invalid ${description} identification '${change.entityId}'!`);

    const operator = operatorNamed(content, ownerId);

    if (operator === undefined)
        throw new POIError(`Change ${index}: the charging station operator '${ownerId}' of the ${what} does not exist!`);

    // The entity, as its operator keeps it, and its actual parent.
    const found = find(operator, change.entityType, change.entityId);

    if (
        found !== undefined &&
        change.parentEntityType !== undefined &&
        (change.parentEntityType !== found.parentType ||
            storedId(operator, change.parentEntityType, change.parentEntityId) !== found.parentId)
    )
        throw new POIError(
            `Change ${index}: the ${what} belongs to ${found.parentType} '${found.parentId}', not to ${change.parentEntityType} '${change.parentEntityId}'!`,
        );

    // An element change is applied as the change of the property it amounts to.
    change = resolveElementChange(change, found?.entity, what, index);

    if (change.kind !== 'Add' && found === undefined) throw new POIError(`Change ${index}: the ${what} does not exist!`);

    // Every change but an Add changes an entity that exists.
    const existing = (): Found => required(found, `Change ${index}: the ${what} does not exist!`);

    const isProperty = change.kind === 'UpdateProperty' || change.kind === 'RemoveProperty';

    checkOldValue(change, isProperty ? get(existing().entity, change.propertyName ?? '') : found?.entity, index, what);

    let parentType = found?.parentType;
    let parentId = found?.parentId;

    switch (change.kind) {
        case 'UpdateProperty':
        case 'RemoveProperty': {
            const infrastructure = required(INFRASTRUCTURE[change.entityType], change.entityType);
            if (!infrastructure.changeable.includes(change.propertyName ?? ''))
                throw new POIError(
                    `Change ${index}: the property '${change.propertyName ?? ''}' of ${withArticle(infrastructure.what, false)} can not be changed!`,
                );
            applyProperty(heldChecks, existing().entity, change, index, what, createdAt);
            break;
        }

        case 'Add': {
            if (found !== undefined) throw new POIError(`Change ${index}: the ${what} already exists!`);

            // Its identification as its type writes it, e.g. DE*GEF*EG9, not DEGEFEG9: the content holds it so, and WWCP_POI3
            // refuses it otherwise (`TryHeldAsGiven`), after the operator is read again.
            const added = entityToAdd(
                heldChecks,
                change,
                index,
                what,
                createdAt,
                INFRASTRUCTURE_IDS[change.entityType]?.(change.entityId)?.text,
            );

            // The parent it is added to, in WWCP_POI3's words (`TryFindParentArray`): its operator, its charging pool or its
            // charging station, named in every spelling its type considers equal.
            let holder: JSONObject | undefined;
            let property: string;

            if (OPERATOR_CHILD_ARRAYS[change.entityType] !== undefined || change.entityType === 'ChargingPool') {
                if (
                    change.parentEntityType !== undefined &&
                    (change.parentEntityType !== 'ChargingStationOperator' ||
                        storedId(operator, 'ChargingStationOperator', change.parentEntityId) === undefined)
                )
                    throw new POIError(
                        `Change ${index}: ${withArticle(what, false)} belongs to ChargingStationOperator '${asText(operator['@id'])}', not to ${change.parentEntityType} '${change.parentEntityId ?? ''}'!`,
                    );
                holder = operator;
                property = OPERATOR_CHILD_ARRAYS[change.entityType] ?? 'chargingPools';
            } else if (change.entityType === 'ChargingStation') {
                if (change.parentEntityType !== 'ChargingPool' || change.parentEntityId === undefined)
                    throw new POIError(
                        `Change ${index}: adding the charging station '${change.entityId}' needs its ChargingPool as its parent!`,
                    );
                holder = find(operator, 'ChargingPool', change.parentEntityId)?.entity;
                property = 'chargingStations';
                if (holder === undefined)
                    throw new POIError(
                        `Change ${index}: the charging pool '${change.parentEntityId}' of the charging station '${change.entityId}' does not exist!`,
                    );
            } else {
                if (change.parentEntityType !== 'ChargingStation' || change.parentEntityId === undefined)
                    throw new POIError(
                        `Change ${index}: adding the EVSE '${change.entityId}' needs its ChargingStation as its parent!`,
                    );
                holder = find(operator, 'ChargingStation', change.parentEntityId)?.entity;
                property = 'EVSEs';
                if (holder === undefined)
                    throw new POIError(
                        `Change ${index}: the charging station '${change.parentEntityId}' of the EVSE '${change.entityId}' does not exist!`,
                    );
            }

            // The parent as its operator keeps it, whose last change it is.
            parentType = change.parentEntityType ?? 'ChargingStationOperator';
            parentId = storedId(operator, parentType, change.parentEntityId ?? asText(operator['@id']));

            const children = get(holder, property);

            if (children === undefined) set(holder, property, [added]);
            else if (isArray(children)) insertOrdered(children, added);
            else throw new POIError(`Change ${index}: '${property}' of ${parentType} '${parentId}' is no array!`);

            break;
        }

        case 'Remove': {
            const { entity, container, holder, property } = existing();
            container.splice(container.indexOf(entity), 1);
            if (container.length === 0) unset(holder, property);
            break;
        }

        default:
            throw new POIError(
                `Change ${index}: ${change.kind} of ${withArticle(INFRASTRUCTURE[change.entityType]?.what ?? change.entityType, false)} is not supported by this library yet!`,
            );
    }

    // What embeds it changed with it, at the time of the change set.
    touchParents(operator, parentType, parentId, createdAt);

    return { type: 'ChargingStationOperator', json: operator };
}
