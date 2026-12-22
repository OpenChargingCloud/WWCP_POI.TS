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

import { toTimestamp } from '../../common.ts';
import { POIError } from '../../errors.ts';
import { etagToJSON } from '../../etags.ts';
import { type JSONObject, get, isObject, clone, without, type JSONValue } from '../../json/value.ts';
import { timestampOf } from '../../network/poiJSON.ts';
import { RoamingNetwork } from '../../network/roamingNetwork.ts';
import { type Change, ChangeSet, isElementChange, entityPropertyName, CHANGE_SET_CONTEXT } from '../changeSet.ts';
import { buildChange, applyElement } from '../elements.ts';
import {
    PARTY_REGISTRIES,
    PARTY_CHILD_TYPES,
    ENERGY_METER_CHILD_TYPES,
    EMBEDDED_TYPES,
    INFRASTRUCTURE,
    NETWORK_ARRAYS,
    INFRASTRUCTURE_TYPES,
    operatorIdOf,
} from './catalog.ts';
import { applyOne } from './dispatch.ts';
import { energyMeterChildOf } from './embedded.ts';
import { objectsOf, sameId, embeddedTypeOf, embeddedOf, operatorNamed, find } from './entities.ts';
import { checkOperatorChanges, changedReleaseVersion, checkKeyHolders } from './finalize.ts';
import { NETWORK_PROPERTIES, partyNamed, partyChildOf } from './parties.ts';

/** The properties of an entity type a change set can update or remove (`ChangeableProperties` of `RoamingNetwork.Merge.cs`). */
export function changeablePropertiesOf(entityType: string): ReadonlySet<string> {
    if (entityType === 'RoamingNetwork') return new Set(NETWORK_PROPERTIES);

    const registry = PARTY_REGISTRIES[entityType];
    if (registry !== undefined) return new Set(registry.changeable);

    const partyChild = PARTY_CHILD_TYPES[entityType];
    if (partyChild !== undefined) return new Set(partyChild.changeable);

    const energyMeterChild = ENERGY_METER_CHILD_TYPES[entityType];
    if (energyMeterChild !== undefined) return new Set(energyMeterChild.changeable);

    const embedded = EMBEDDED_TYPES[entityType];
    if (embedded !== undefined) return new Set(embedded.changeable);

    const infrastructure = INFRASTRUCTURE[entityType];
    if (infrastructure !== undefined) return new Set(infrastructure.changeable);

    return new Set();
}

/** Finds the JSON object of the entity a change targets in `content`, before `change` is applied. */
function currentEntityInContent(content: JSONObject, change: Change): JSONObject | undefined {
    if (change.entityType === 'RoamingNetwork') return change.entityId === content['@id'] ? content : undefined;

    if (change.entityType === 'RoamingNetworkOperator') {
        const op = get(content, 'operator');
        return isObject(op) && op['@id'] === change.entityId ? op : undefined;
    }

    const networkArray = NETWORK_ARRAYS[change.entityType];
    if (networkArray !== undefined) return objectsOf(get(content, networkArray)).find(item => item['@id'] === change.entityId);

    const partyChild = PARTY_CHILD_TYPES[change.entityType];
    if (partyChild !== undefined) {
        if (partyChild.inParent !== undefined) {
            const party =
                change.parentEntityType === partyChild.parentType
                    ? partyNamed(content, partyChild.parentType, change.parentEntityId)
                    : undefined;
            return party === undefined
                ? undefined
                : objectsOf(get(party, partyChild.property)).find(
                      item => typeof item['@id'] === 'string' && sameId(item['@id'], change.entityId),
                  );
        }
        return partyChildOf(content, partyChild, change.entityId)?.child;
    }

    const energyMeterChild = ENERGY_METER_CHILD_TYPES[change.entityType];
    if (energyMeterChild !== undefined) return energyMeterChildOf(content, energyMeterChild, change.entityId)?.child;

    const embeddedType = embeddedTypeOf(content, change);
    if (embeddedType !== undefined) return embeddedOf(content, embeddedType, change.entityId)?.child;

    if (INFRASTRUCTURE_TYPES.has(change.entityType)) {
        const ownerId = operatorIdOf(change.entityType, change.entityId);
        const operator = ownerId === undefined ? undefined : operatorNamed(content, ownerId);
        return operator === undefined ? undefined : find(operator, change.entityType, change.entityId)?.entity;
    }

    return undefined;
}

/**
 * Applies deterministic merge changes to `left` as `TryApplyChanges(..., AsHeld: true)` of `WWCP_POI3` does: records the
 * exact `oldValue` each change finds (and strips top-level `lastChange` from added entities), validates the resulting
 * roaming network, and returns the merged `RoamingNetwork` together with the unsigned merge `ChangeSet`.
 */
export function applyMergeChanges(
    left: RoamingNetwork,
    pendingChanges: readonly Change[],
    changeSetId: string,
    createdAt: number,
): { readonly network: RoamingNetwork; readonly changeSet: ChangeSet } {
    const content = clone(left.content);
    const lastChangeText = get(left.content, 'lastChange');
    const leftLastChange = typeof lastChangeText === 'string' ? timestampOf(lastChangeText) : undefined;
    const stamp = toTimestamp(leftLastChange !== undefined && leftLastChange > createdAt ? leftLastChange : createdAt);

    const recordedChanges: Change[] = [];

    pendingChanges.forEach((rawChange, index) => {
        let change = rawChange;

        if (change.kind === 'Add') {
            if (isObject(change.newValue) && get(change.newValue, 'lastChange') !== undefined)
                change = buildChange({
                    kind: 'Add',
                    entityType: change.entityType,
                    entityId: change.entityId,
                    newValue: without(change.newValue, 'lastChange'),
                    ...(change.parentEntityType === undefined ? {} : { parentEntityType: change.parentEntityType }),
                    ...(change.parentEntityId === undefined ? {} : { parentEntityId: change.parentEntityId }),
                });
        } else if (change.kind !== 'AddElement' && change.oldValue === undefined) {
            const entity = currentEntityInContent(content, change);
            let foundOld: JSONValue | undefined;

            if (isElementChange(change)) {
                const prop = entityPropertyName(change) ?? '';
                const applied = applyElement(change, entity === undefined ? undefined : get(entity, prop));
                foundOld = applied.error === undefined ? applied.current : undefined;
            } else if (change.kind === 'UpdateProperty' || change.kind === 'RemoveProperty') {
                const prop = change.propertyName ?? '';
                foundOld =
                    change.entityType === 'RoamingNetwork'
                        ? NETWORK_PROPERTIES.includes(prop)
                            ? get(content, prop)
                            : undefined
                        : entity === undefined
                          ? undefined
                          : get(entity, prop);
            } else {
                foundOld = entity === undefined ? undefined : clone(entity);
            }

            change = buildChange({
                kind: change.kind,
                entityType: change.entityType,
                entityId: change.entityId,
                oldValue: foundOld ?? null,
                ...(change.propertyName === undefined ? {} : { propertyName: change.propertyName }),
                ...(change.newValue === undefined ? {} : { newValue: change.newValue }),
                ...(change.parentEntityType === undefined ? {} : { parentEntityType: change.parentEntityType }),
                ...(change.parentEntityId === undefined ? {} : { parentEntityId: change.parentEntityId }),
                ...(change.elementPath === undefined ? {} : { elementPath: change.elementPath }),
            });
        }

        applyOne(left, content, change, index, stamp);
        recordedChanges.push(change);
    });

    checkOperatorChanges(content);

    const changedVersion = changedReleaseVersion(left.content, content);

    if (changedVersion !== undefined) throw new POIError(changedVersion);

    content['lastChange'] = stamp;

    const after = RoamingNetwork.afterChangeSet(content, left.content);

    checkKeyHolders(left, after);

    const beforeETags = left
        .eTags()
        .filter(eTag => eTag.format !== 'effectiveTree')
        .map(eTag => etagToJSON(eTag, 'hex'));
    const afterETags = after
        .eTags()
        .filter(eTag => eTag.format !== 'effectiveTree')
        .map(eTag => etagToJSON(eTag, 'hex'));

    const changeSetJSON: JSONObject = {
        '@context': CHANGE_SET_CONTEXT,
        '@id': changeSetId,
        roamingNetworkId: left.id,
        createdAt: toTimestamp(createdAt),
        description: { en: 'Merge' },
        changes: recordedChanges.map(change => change.json),
        beforeETags,
        afterETags,
    };

    return { network: after, changeSet: ChangeSet.parse(changeSetJSON) };
}
