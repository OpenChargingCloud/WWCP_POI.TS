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
import { required, POIError } from '../../errors.ts';
import {
    type JSONObject,
    asText,
    get,
    set,
    isArray,
    type JSONArray,
    unset,
    isObject,
    without,
    type JSONValue,
} from '../../json/value.ts';
import { dataLicenses } from '../../network/poiValues.ts';
import { invalidTreeHashAlgorithms, invalidNetworkURLs } from '../../network/reading.ts';
import { trimmed } from '../../network/versionTexts.ts';
import { contentText } from '../../network/writtenForm.ts';
import { type Change, entityPropertyName } from '../changeSet.ts';
import { NETWORK_ARRAYS, PARTY_REGISTRIES, type PartyChildType, PARTY_CHILD_TYPES, RNO_PROPERTIES } from './catalog.ts';
import { objectsOf, insertOrdered, sameId } from './entities.ts';
import {
    type HeldChecks,
    type Changed,
    resolveElementChange,
    checkOldValue,
    applyProperty,
    entityToAdd,
    asGiven,
    oldValueMatches,
} from './properties.ts';

export function applyNetworkArrayChange(
    heldChecks: HeldChecks,
    content: JSONObject,
    change: Change,
    index: number,
    createdAt: string,
): Changed | undefined {
    const property = required(NETWORK_ARRAYS[change.entityType], `Change ${index}: ${change.entityType} is no party!`);
    const registry = required(PARTY_REGISTRIES[change.entityType], `Change ${index}: ${change.entityType} is no party!`);
    const what = `${registry.what} '${change.entityId}'`;

    if (
        change.parentEntityType !== undefined &&
        (change.parentEntityType !== 'RoamingNetwork' || change.parentEntityId !== content['@id'])
    )
        throw new POIError(
            `Change ${index}: ${registry.article} ${registry.what} of this roaming network belongs to RoamingNetwork '${asText(content['@id'])}', not to ${change.parentEntityType} '${change.parentEntityId}'!`,
        );

    const array = get(content, property);
    const entity = objectsOf(array).find(item => item['@id'] === change.entityId);

    // An element change is applied as the change of the property it amounts to.
    change = resolveElementChange(change, entity, what, index);

    const isProperty = change.kind === 'UpdateProperty' || change.kind === 'RemoveProperty';

    if (isProperty && entity === undefined) throw new POIError(`Change ${index}: the ${what} does not exist!`);

    // Its children, e.g. its models, are changed on their own: by a key that may sign them.
    if (isProperty && !registry.changeable.includes(change.propertyName ?? ''))
        throw new POIError(
            `Change ${index}: the property '${change.propertyName ?? ''}' of ${registry.article} ${registry.what} can not be changed!`,
        );

    const existing = (): JSONObject => required(entity, `Change ${index}: the ${what} does not exist!`);

    checkOldValue(change, isProperty ? get(existing(), change.propertyName ?? '') : entity, index, what);

    switch (change.kind) {
        case 'UpdateProperty':
        case 'RemoveProperty':
            applyProperty(heldChecks, existing(), change, index, what, createdAt);
            return { type: change.entityType, json: existing() };

        case 'Add': {
            if (entity !== undefined) throw new POIError(`Change ${index}: the ${what} already exists!`);
            const added = entityToAdd(heldChecks, change, index, what, createdAt);
            if (array === undefined) set(content, property, [added]);
            else if (isArray(array)) insertOrdered(array, added);
            return { type: change.entityType, json: added };
        }

        case 'Remove': {
            if (entity === undefined) throw new POIError(`Change ${index}: the ${what} does not exist!`);
            const items = array as JSONArray;
            items.splice(items.indexOf(entity), 1);
            if (items.length === 0) unset(content, property);
            return undefined;
        }

        default:
            throw new POIError(
                `Change ${index}: ${change.kind} of ${registry.article} ${registry.what} is not supported by this library yet!`,
            );
    }
}

/** The party of a type embedding a release or a certificate of an identification, and where. */
export function partyChildOf(
    content: JSONObject,
    type: PartyChildType,
    childId: string,
): { party: JSONObject; children: JSONArray; child: JSONObject } | undefined {
    for (const party of objectsOf(get(content, type.parents))) {
        const children = get(party, type.property);
        const child = objectsOf(children).find(item => typeof item['@id'] === 'string' && sameId(item['@id'], childId));
        if (child !== undefined) return { party, children: children as JSONArray, child };
    }

    return undefined;
}

/** The party of a type an identification names, in any spelling its identification considers equal. */
export function partyNamed(content: JSONObject, type: string, id: string | undefined): JSONObject | undefined {
    const property = NETWORK_ARRAYS[type];
    return property === undefined || id === undefined
        ? undefined
        : objectsOf(get(content, property)).find(party => typeof party['@id'] === 'string' && sameId(party['@id'], id));
}

/** A model of the manufacturer a change names as its parent, and where: its identification is unique within it only. */
function partyChildIn(
    content: JSONObject,
    type: PartyChildType,
    change: Change,
    index: number,
): { party: JSONObject; found: { party: JSONObject; children: JSONArray; child: JSONObject } | undefined } {
    const party =
        change.parentEntityType === type.parentType ? partyNamed(content, type.parentType, change.parentEntityId) : undefined;

    if (party === undefined)
        throw new POIError(
            `Change ${index}: the ${type.what} '${change.entityId}' needs its ${type.parentType}, an existing one!`,
        );

    const children = get(party, type.property);
    const child = objectsOf(children).find(item => typeof item['@id'] === 'string' && sameId(item['@id'], change.entityId));

    return { party, found: child === undefined ? undefined : { party, children: children as JSONArray, child } };
}

/**
 * Applies a change of a model of a charging station or energy meter manufacturer, of a release of a transparency software
 * manufacturer or of a certificate of a conformity assessment body (`TryApplyModelChange`,
 * `TryApplyTransparencySoftwareChange`, `TryApplyConformityCertificateChange`): added to the party an `Add` names
 * as its parent, changed and removed in the one embedding it, a model in the manufacturer every change of it names; the
 * party changes with it.
 */
export function applyPartyChildChange(
    heldChecks: HeldChecks,
    content: JSONObject,
    change: Change,
    index: number,
    createdAt: string,
): Changed {
    const type = required(PARTY_CHILD_TYPES[change.entityType], `Change ${index}: ${change.entityType} is no child of a party!`);
    const what = `${type.what} '${change.entityId}'`;

    if (type.inParent !== undefined) {
        const { party, found } = partyChildIn(content, type, change, index);

        if (change.kind === 'Add' && found !== undefined)
            throw new POIError(`Change ${index}: the ${what} already exists, at the ${type.inParent} '${asText(party['@id'])}'!`);

        if (change.kind !== 'Add' && found === undefined)
            throw new POIError(`Change ${index}: the ${what} of the ${type.inParent} '${asText(party['@id'])}' does not exist!`);

        applyPartyChild(heldChecks, type, party, found, change, index, what, createdAt);
        return { type: type.parentType, json: party };
    }

    const found = partyChildOf(content, type, change.entityId);
    let party: JSONObject;

    if (change.kind === 'Add') {
        if (found !== undefined)
            throw new POIError(
                `Change ${index}: the ${what} already exists, at the ${type.parentType} '${asText(found.party['@id'])}'!`,
            );

        const parent =
            change.parentEntityType === type.parentType ? partyNamed(content, type.parentType, change.parentEntityId) : undefined;

        if (parent === undefined)
            throw new POIError(`Change ${index}: the ${what} to add needs its ${type.parentType}, an existing one!`);

        party = parent;
    } else {
        if (found === undefined) throw new POIError(`Change ${index}: the ${what} does not exist!`);

        if (
            change.parentEntityType !== undefined &&
            (change.parentEntityType !== type.parentType ||
                change.parentEntityId === undefined ||
                !sameId(change.parentEntityId, asText(found.party['@id'])))
        )
            throw new POIError(
                `Change ${index}: the ${what} belongs to ${type.parentType} '${asText(found.party['@id'])}', not to ${change.parentEntityType} '${change.parentEntityId ?? ''}'!`,
            );

        party = found.party;
    }

    applyPartyChild(heldChecks, type, party, found, change, index, what, createdAt);

    return { type: type.parentType, json: party };
}

/** Applies a change of a model, a release or a certificate to the party embedding it, or adding it. */
function applyPartyChild(
    heldChecks: HeldChecks,
    type: PartyChildType,
    party: JSONObject,
    found: { children: JSONArray; child: JSONObject } | undefined,
    change: Change,
    index: number,
    what: string,
    createdAt: string,
): void {
    // An element change is applied as the change of the property it amounts to.
    change = resolveElementChange(change, found?.child, what, index);

    const isProperty = change.kind === 'UpdateProperty' || change.kind === 'RemoveProperty';
    const existing = (): { children: JSONArray; child: JSONObject } =>
        required(found, `Change ${index}: the ${what} does not exist!`);

    checkOldValue(change, isProperty ? get(existing().child, change.propertyName ?? '') : found?.child, index, what);

    switch (change.kind) {
        // Models, releases and certificates have no timestamps of their own.
        case 'UpdateProperty':
        case 'RemoveProperty': {
            const property = change.propertyName ?? '';
            const child = existing().child;

            if (!type.changeable.includes(property))
                throw new POIError(
                    type.keepsVersion === true && property === 'version'
                        ? `Change ${index}: the version of the ${what} can not be changed: a new version is a new release!`
                        : `Change ${index}: the property '${property}' of ${withArticle(type.what, false)} can not be changed!`,
                );

            if (change.kind === 'RemoveProperty') {
                if (get(child, property) === undefined)
                    throw new POIError(`Change ${index}: the property '${property}' of the ${what} does not exist!`);
                unset(child, property);
            } else {
                if (change.newValue === undefined) throw new POIError(`Change ${index}: an UpdateProperty needs its newValue!`);
                set(child, property, asGiven(heldChecks, change.newValue, property, change, index, what));
            }

            break;
        }

        case 'Add': {
            if (
                !isObject(change.newValue) ||
                typeof change.newValue['@id'] !== 'string' ||
                !sameId(change.newValue['@id'], change.entityId)
            )
                throw new POIError(
                    `Change ${index}: the ${type.what} to add must be a JSON object with the identification '${change.entityId}'!`,
                );

            const added = asGiven(
                heldChecks,
                without(change.newValue, 'lastChange'),
                undefined,
                change,
                index,
                what,
            ) as JSONObject;
            const children = get(party, type.property);

            if (children === undefined) set(party, type.property, [added]);
            else if (isArray(children)) insertOrdered(children, added);
            else
                throw new POIError(
                    `Change ${index}: '${type.property}' of ${type.parentType} '${asText(party['@id'])}' is no array!`,
                );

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
}

/** The properties of the roaming network itself a change set can update or remove. */
export const NETWORK_PROPERTIES = [
    'name',
    'description',
    'dataSource',
    'dataLicenses',
    'treeHashAlgorithms',
    'urls',
    'customData',
];

/**
 * The error, when WWCP_POI3 refuses the new value of a property of the roaming network itself as it takes it
 * (RoamingNetwork.ChangeSets.cs), in its words; undefined where it takes it.
 */
function invalidNetworkValue(property: string, value: JSONValue, roamingNetworkId: string): string | undefined {
    switch (property) {
        case 'name':
        case 'description':
            return isObject(value) ? undefined : `invalid ${property}: A multi-language text must be a JSON object!`;

        case 'dataSource':
            return typeof value === 'string' && trimmed(value) !== '' ? undefined : 'the data source must be a nonempty text!';

        case 'dataLicenses':
            return dataLicenses({ dataLicenses: value });

        case 'treeHashAlgorithms':
            return value === null
                ? 'the tree hash algorithms must be an array of hash algorithms!'
                : invalidTreeHashAlgorithms(value);

        case 'urls':
            return invalidNetworkURLs(value, roamingNetworkId);

        case 'customData':
            return isObject(value) ? undefined : 'the custom data must be a JSON object!';

        case 'signingKeys':
        case 'identityKeys':
            return 'a roaming network has no keys of its own: they are the keys of its RoamingNetworkOperator!';

        default:
            return `the property '${property}' of a roaming network can not be changed!`;
    }
}

/**
 * Applies a change of the roaming network itself as WWCP_POI3 does (RoamingNetwork.ChangeSets.cs): its old value
 * compared, then a new value it takes, or a property it has removed.
 */
export function applyNetworkChange(
    heldChecks: HeldChecks,
    content: JSONObject,
    change: Change,
    index: number,
    createdAt: string,
): void {
    const what = `roaming network '${asText(content['@id'])}'`;

    // An element change is applied as the change of the property it amounts to, of the properties of its own only.
    const own: JSONObject = {};
    const ownValue = (property: string): JSONValue | undefined =>
        NETWORK_PROPERTIES.includes(property) ? get(content, property) : undefined;
    const given = entityPropertyName(change) ?? '';
    const held = ownValue(given);

    if (held !== undefined) set(own, given, held);

    change = resolveElementChange(change, own, what, index);

    const property = change.propertyName ?? '';
    const current = ownValue(property);

    // Named as the property of no entity, whatever the change.
    if (change.oldValue !== undefined && !oldValueMatches(change.oldValue, current))
        throw new POIError(
            `Change ${index}: the property '${property}' is no longer the expected old value, but '${contentText(current)}'!`,
        );

    switch (change.kind) {
        case 'UpdateProperty': {
            const invalid =
                change.newValue === undefined
                    ? undefined
                    : invalidNetworkValue(property, change.newValue, asText(content['@id']));
            if (invalid !== undefined) throw new POIError(`Change ${index}: ${invalid}`);
            break;
        }

        case 'RemoveProperty':
            if (current === undefined) throw new POIError(`Change ${index}: the property '${property}' does not exist!`);
            break;

        default:
            throw new POIError(`Change ${index}: ${change.kind} of the roaming network itself is not supported yet!`);
    }

    applyProperty(heldChecks, content, change, index, what, createdAt);
}

/**
 * Applies a change of the roaming network operator as WWCP_POI3 does (`TryApplyRegistryChange`): changed, but neither added
 * nor removed, of this roaming network.
 */
export function applyOperatorChange(
    heldChecks: HeldChecks,
    content: JSONObject,
    change: Change,
    index: number,
    createdAt: string,
): Changed {
    if (change.kind === 'Add' || change.kind === 'Remove')
        throw new POIError(`Change ${index}: the operator of a roaming network is changed, but neither added nor removed!`);

    if (
        change.parentEntityType !== undefined &&
        (change.parentEntityType !== 'RoamingNetwork' || change.parentEntityId !== content['@id'])
    )
        throw new POIError(
            `Change ${index}: a roaming network operator of this roaming network belongs to RoamingNetwork '${asText(content['@id'])}', not to ${change.parentEntityType} '${change.parentEntityId}'!`,
        );

    const operator = get(content, 'operator');

    if (!isObject(operator) || operator['@id'] !== change.entityId)
        throw new POIError(`Change ${index}: the roaming network operator '${change.entityId}' does not exist!`);

    // An element change is applied as the change of the property it amounts to.
    change = resolveElementChange(change, operator, `roaming network operator '${change.entityId}'`, index);

    if (change.kind !== 'UpdateProperty' && change.kind !== 'RemoveProperty')
        throw new POIError(`Change ${index}: the operator of a roaming network is changed, but neither added nor removed!`);

    if (!RNO_PROPERTIES.includes(change.propertyName ?? ''))
        throw new POIError(
            `Change ${index}: the property '${change.propertyName ?? ''}' of a roaming network operator can not be changed!`,
        );

    checkOldValue(change, get(operator, change.propertyName ?? ''), index, `roaming network operator '${change.entityId}'`);
    applyProperty(heldChecks, operator, change, index, `roaming network operator '${change.entityId}'`, createdAt);

    return { type: 'RoamingNetworkOperator', json: operator };
}
