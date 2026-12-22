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
import { type JSONValue, clone, isObject, sameValue, type JSONObject, get, unset, set, without } from '../../json/value.ts';
import { notWritten, heldAs, contentText } from '../../network/writtenForm.ts';
import { type Change, isElementChange, entityPropertyName } from '../changeSet.ts';
import { applyElement, pathText } from '../elements.ts';

/** A change as it is applied: an element change as the change of the property it amounts to, which names it. */
type AppliedChange = Change & { readonly elementChange?: Change };

/** Delayed until the changed party has been read again. Each change owns its own queue. */
export type HeldChecks = (() => void)[];

/**
 * A new value as a change gives it, which is what the content holds (section 4, "New values"): applied as it is, and refused
 * when it is written otherwise, as WWCP_POI refuses it (`notHeldAsGiven`), after the party it changed is read again. A
 * value WWCP_POI writes otherwise in another way, e.g. an identification in another case, ends in other after ETags here.
 */
export function asGiven(
    heldChecks: HeldChecks,
    value: JSONValue,
    property: string | undefined,
    change: AppliedChange,
    index: number,
    what: string,
    heldId?: string,
): JSONValue {
    const check = (): void => {
        const refused = notHeldAsGiven(value, property, change, index, what, heldId);
        if (refused !== undefined) throw new POIError(refused);
    };

    heldChecks.push(check);

    return clone(value);
}

/**
 * Why the content does not hold the new value of a change as the change gives it, in the words of WWCP_POI3
 * (`TryHeldAsGiven`): of an `UpdateProperty` the property, of an `Add` the entity without its lastChange, of an `AddElement`
 * or a `ReplaceElement` the element, of an `UpdateElementProperty` the property of the element, compared as content with
 * what the content holds there, as far as this library tells it (`heldAs`), named; undefined where it does. A removal
 * gives no new value. Where this library tells only where it is written otherwise, that is named.
 */
function notHeldAsGiven(
    given: JSONValue,
    property: string | undefined,
    change: AppliedChange,
    index: number,
    what: string,
    heldId: string | undefined,
): string | undefined {
    const element = change.elementChange;

    if (element !== undefined && (element.kind === 'RemoveElement' || element.kind === 'RemoveElementProperty')) return undefined;

    // The quorum of a roaming network operator of one is written as none: it is removed, not given as 1 (4.1).
    if (property === 'minConsensus' && given === 1 && element === undefined && what.startsWith('roaming network operator '))
        return `Change ${index}: the property 'minConsensus' of the ${what} is given as '1', which the content does not hold at all!`;

    const found = notWritten(given, property, property ?? '', 'new value');

    if (found === undefined && (heldId === undefined || !isObject(given) || given['@id'] === heldId)) return undefined;

    const held = heldAs(given, property);

    if (held === undefined)
        return found === undefined
            ? undefined
            : `Change ${index}, the ${what}${change.kind === 'Add' ? ' to add' : ''}: ${found.path === '' ? 'it' : `'${found.path}'`} is not given as the content holds it: ${found.reason}!`;

    // Its identification as its type writes it, e.g. DE*GEF*EG9, not DEGEFEG9.
    let heldValue = heldId !== undefined && isObject(held.value) ? { ...held.value, '@id': heldId } : held.value;
    let givenValue = given;
    let named: string;

    if (element !== undefined) {
        const elementProperty = element.kind === 'UpdateElementProperty';
        const removal = applyElement(
            {
                ...element,
                kind: elementProperty ? 'RemoveElementProperty' : 'RemoveElement',
                oldValue: undefined,
                newValue: undefined,
            },
            heldValue,
        );

        named = `'${pathText(element.elementPath ?? [], elementProperty ? element.propertyName : undefined)}' of the ${what}`;
        givenValue = element.newValue ?? null;
        heldValue = removal.error === undefined ? removal.current : undefined;
    } else named = change.kind === 'Add' ? `the ${what} to add` : `the property '${property ?? ''}' of the ${what}`;

    if (heldValue === undefined)
        return `Change ${index}: ${named} is given as '${contentText(givenValue)}', which the content does not hold at all!`;

    return sameValue(givenValue, heldValue)
        ? undefined
        : `Change ${index}: ${named} is not given as the content holds it, '${contentText(heldValue)}'!`;
}

/** Whether an old value names the value found, as the C# implementation compares them: JSON `null` expects it absent. */
export const oldValueMatches = (oldValue: JSONValue, current: JSONValue | undefined): boolean =>
    oldValue === null ? current === undefined : current !== undefined && sameValue(oldValue, current);

/**
 * Compares an old value as the C# implementation does: JSON `null` expects the value absent. A property change names the
 * value it found, "absent" for none, every other change whether the entity exists.
 */
export function checkOldValue(change: Change, current: JSONValue | undefined, index: number, what: string): void {
    if (change.oldValue === undefined) return;

    if (!oldValueMatches(change.oldValue, current))
        throw new POIError(
            change.propertyName !== undefined && (change.kind === 'UpdateProperty' || change.kind === 'RemoveProperty')
                ? `Change ${index}: the property '${change.propertyName}' of the ${what} is no longer the expected old value, but '${contentText(current)}'!`
                : `Change ${index}: the ${what} is no longer the expected old value${current === undefined ? ': it does not exist' : ''}!`,
        );
}

/**
 * The change of the property of an entity an element change amounts to (`TryResolveElementChange`): the `UpdateProperty`
 * of the property its path starts with, or its `RemoveProperty` when nothing is left, after its old value is compared with
 * the element, or the property of the element, it addresses, so that concurrent changes of other elements of the same
 * property do not conflict with it. It is checked as that change then: as a property a change set can change, and by the
 * written form of its new value. Keys, and the tree hash algorithms, whose order is content, are changed as a whole. Any
 * other change stays as it is.
 */
export function resolveElementChange(change: Change, entity: JSONObject | undefined, what: string, index: number): AppliedChange {
    if (!isElementChange(change)) return change;

    const property = required(entityPropertyName(change), `Change ${index}: ${change.kind} needs an element path!`);

    if (entity === undefined) throw new POIError(`Change ${index}: the ${what} does not exist!`);

    if (property === 'signingKeys' || property === 'identityKeys' || property === 'treeHashAlgorithms' || property === 'urls')
        throw new POIError(`Change ${index}: the ${property} of the ${what} are changed as a whole, not element by element!`);

    const applied = applyElement(change, get(entity, property));

    if (applied.error !== undefined) throw new POIError(`Change ${index}: ${change.kind} of the ${what}: ${applied.error}`);

    if (change.oldValue !== undefined && !oldValueMatches(change.oldValue, applied.current))
        throw new POIError(
            `Change ${index}: '${pathText(change.elementPath ?? [], change.propertyName)}' of the ${what} is no longer the expected old value, but '${contentText(applied.current)}'!`,
        );

    return {
        ...change,
        kind: applied.newValue === undefined ? 'RemoveProperty' : 'UpdateProperty',
        propertyName: property,
        oldValue: undefined,
        newValue: applied.newValue,
        elementPath: undefined,
        elementChange: change,
    };
}

/** Applies an `UpdateProperty` or a `RemoveProperty` to an entity, and its `lastChange`, where it has one. */
export function applyProperty(
    heldChecks: HeldChecks,
    entity: JSONObject,
    change: AppliedChange,
    index: number,
    what: string,
    lastChange: string | undefined,
): void {
    const property = change.propertyName;

    if (property === undefined || property === '@id' || property === 'created' || property === 'lastChange')
        throw new POIError(
            `Change ${index}: the property '${property ?? ''}' of ${withArticle(what, false)} can not be changed!`,
        );

    if (change.kind === 'RemoveProperty') {
        if (get(entity, property) === undefined)
            throw new POIError(`Change ${index}: the property '${property}' of the ${what} does not exist!`);
        unset(entity, property);
    } else {
        if (change.newValue === undefined) throw new POIError(`Change ${index}: an UpdateProperty needs its newValue!`);
        set(entity, property, asGiven(heldChecks, change.newValue, property, change, index, what));
    }

    if (lastChange !== undefined) entity['lastChange'] = lastChange;
}

/** The entity to add of a change: an object of the identification the change names, with its timestamps. */
export function entityToAdd(
    heldChecks: HeldChecks,
    change: Change,
    index: number,
    what: string,
    createdAt: string,
    heldId?: string,
): JSONObject {
    if (!isObject(change.newValue) || change.newValue['@id'] !== change.entityId)
        throw new POIError(
            `Change ${index}: the ${what} to add must be a JSON object with the identification '${change.entityId}'!`,
        );

    // The change set sets its lastChange, whatever an added entity gives.
    const added = asGiven(
        heldChecks,
        without(change.newValue, 'lastChange'),
        undefined,
        change,
        index,
        what,
        heldId,
    ) as JSONObject;

    if (get(added, 'created') === undefined) added['created'] = createdAt;

    added['lastChange'] = createdAt;

    return added;
}

/** The party a change changed, by its entity type, as the content holds it after the change. */
export interface Changed {
    readonly type: string;
    readonly json: JSONObject;
}
