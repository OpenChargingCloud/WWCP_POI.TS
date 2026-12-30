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

import { get, isArray, isObject, type JSONObject, type JSONValue } from '../json/value.ts';
import { operatorIdOf } from '../history/changes/catalog.ts';
import { MERGE_CHILDREN, mergeKeyOf } from '../history/preconditions.ts';

/** An entity of a version: what embeds it, and what it embeds. */
interface Place {
    readonly type: string;
    readonly id: string;
    /** Undefined for a party, and for an entity of which nothing given says what embeds it. */
    readonly parent: Place | undefined;
    readonly children: Set<Place>;
}

/** The types of the entities that can embed one of the given type, at any depth. */
const EMBEDDING_TYPES = ((): ReadonlyMap<string, ReadonlySet<string>> => {
    const types = new Map<string, Set<string>>();

    const walk = (type: string, above: readonly string[]): void => {
        for (const [, childType] of MERGE_CHILDREN[type] ?? []) {
            const known = types.get(childType) ?? new Set<string>();
            for (const embedding of above) known.add(embedding);
            types.set(childType, known);
            walk(childType, [...above, childType]);
        }
    };

    walk('RoamingNetwork', []);

    return types;
})();

/** The charging station operator the identification of a charging station operator or of its infrastructure names. */
const operatorNamedBy = (type: string, id: string): string | undefined => {
    if (type === 'ChargingStationOperator') return mergeKeyOf(type, id);
    const operator = operatorIdOf(type, id);
    return operator === undefined ? undefined : mergeKeyOf('ChargingStationOperator', operator);
};

/** The entities of a child array, given completely, or partially as leaves with the entity of each (8.2). */
function entitiesIn(form: JSONValue | undefined): JSONObject[] {
    if (isArray(form)) return form.filter(isObject);
    const leaves = isObject(form) ? get(form, '@leaves') : undefined;
    return isArray(leaves)
        ? leaves.flatMap(leaf => {
              const entity = isObject(leaf) ? get(leaf, '@entity') : undefined;
              return isObject(entity) ? [entity] : [];
          })
        : [];
}

const textOf = (json: JSONObject, property: string): string | undefined => {
    const value = get(json, property);
    return typeof value === 'string' ? value : undefined;
};

/**
 * What embeds which entity in the versions of an archive segment, one after the other: that of its base, moved on by
 * each change. So it tells which entities are below one that is erased, also those a change names without their parent
 * or an earlier commit of the segment added (SPECIFICATION.md 10.6). It applies no change: what the segment no longer
 * says, as its base is pruned, a commit redacted already or the other side of a merge not in it, stays unknown.
 */
export class ArchivePlaces {
    private readonly places = new Map<string, Set<Place>>();

    /** @param base The roaming network of the base of the segment, complete or pruned. */
    constructor(base: JSONValue | undefined) {
        if (isObject(base)) this.embedChildren(undefined, 'RoamingNetwork', base);
    }

    /**
     * Moves on by a change, and gives the entity it changes, where it was before it and where it is after it: more than
     * one place only where the change leaves open which of several of the same identification it means.
     */
    apply(change: JSONObject): readonly Place[] {
        const type = textOf(change, 'entityType');
        const id = textOf(change, 'entityId');

        if (type === undefined || id === undefined || !EMBEDDING_TYPES.has(type)) return [];

        const parentType = textOf(change, 'parentEntityType');
        const parentId = textOf(change, 'parentEntityId');
        const named = parentType === undefined || parentId === undefined ? undefined : { type: parentType, id: parentId };
        const found = this.find(type, id);
        const fitting =
            named === undefined
                ? found
                : found.filter(place => place.parent !== undefined && isNamed(place.parent, named.type, named.id));

        switch (textOf(change, 'kind')) {
            case 'Add': {
                const added = get(change, 'newValue');
                return [this.embed(this.parentOf(type, id, named), type, id, isObject(added) ? added : {})];
            }

            case 'Remove':
                if (fitting.length === 0) return [this.unknown(type, id, named)];
                for (const place of fitting) this.remove(place);
                return fitting;

            default:
                return fitting.length === 0 ? [this.unknown(type, id, named)] : fitting;
        }
    }

    private find(type: string, id: string): readonly Place[] {
        return [...(this.places.get(mergeKeyOf(type, id)) ?? [])];
    }

    /** What embeds an entity a change adds: what it names, or the operator its identification names. */
    private parentOf(type: string, id: string, named: { type: string; id: string } | undefined): Place | undefined {
        if (named !== undefined) return this.find(named.type, named.id)[0] ?? this.embed(undefined, named.type, named.id, {});
        const operator = operatorIdOf(type, id);
        return operator === undefined ? undefined : this.find('ChargingStationOperator', operator)[0];
    }

    /** An entity not known yet, below what the change names as its parent, if it names one. */
    private unknown(type: string, id: string, named: { type: string; id: string } | undefined): Place {
        return { type, id, parent: named === undefined ? undefined : this.parentOf(type, id, named), children: new Set() };
    }

    private embed(parent: Place | undefined, type: string, id: string, json: JSONObject): Place {
        const place: Place = { type, id: textOf(json, '@id') ?? id, parent, children: new Set() };
        const key = mergeKeyOf(type, place.id);
        const known = this.places.get(key) ?? new Set<Place>();

        this.places.set(key, known.add(place));
        parent?.children.add(place);
        this.embedChildren(place, type, json);

        return place;
    }

    private embedChildren(parent: Place | undefined, type: string, json: JSONObject): void {
        for (const [property, childType] of MERGE_CHILDREN[type] ?? [])
            for (const child of entitiesIn(get(json, property))) {
                const id = textOf(child, '@id');
                if (id !== undefined) this.embed(parent, childType, id, child);
            }
    }

    private remove(place: Place): void {
        for (const child of place.children) this.remove(child);
        this.places.get(mergeKeyOf(place.type, place.id))?.delete(place);
        place.parent?.children.delete(place);
    }
}

const isNamed = (place: Place, type: string, id: string): boolean =>
    place.type === type && mergeKeyOf(type, place.id) === mergeKeyOf(type, id);

/**
 * Whether an entity is the given one or below it. Where the segment no longer says what embeds it, it is taken as below
 * whatever can embed it: an entity erased must not be read on because the segment lost where it was. The operator an
 * identification of infrastructure names still tells the infrastructure of two operators apart.
 */
export function isAtOrBelow(place: Place, type: string, id: string): boolean {
    let topmost = place;

    for (let at: Place | undefined = place; at !== undefined; at = at.parent) {
        if (isNamed(at, type, id)) return true;
        topmost = at;
    }

    if (EMBEDDING_TYPES.get(topmost.type)?.has(type) !== true) return false;

    const operator = operatorNamedBy(topmost.type, topmost.id);
    const erased = operatorNamedBy(type, id);

    return operator === undefined || erased === undefined || operator === erased;
}
