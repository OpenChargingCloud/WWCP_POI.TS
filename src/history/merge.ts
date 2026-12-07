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

import { CONTEXT_PREFIX, toTimestamp }        from '../common.ts';
import { ordinal }                            from '../json/canonical.ts';
import { asText, clone, get, isArray, isObject, sameValue, set, unset, without, type JSONObject, type JSONValue } from '../json/value.ts';
import { hash }                               from '../crypto/hash.ts';
import { toHex, utf8 }                        from '../encoding/text.ts';
import { etagToText }                         from '../etags.ts';
import { timestampOf }                        from '../network/poiJSON.ts';
import type { POIPublicKey }                  from '../keys.ts';
import type { RoamingNetwork }                from '../network/roamingNetwork.ts';
import { ChangeSet, MERGE_CHANGE_SET_ID_PREFIX, type Change } from './changeSet.ts';
import { buildChange, diffElements, tryMergeElements } from './elements.ts';
import { applyMergeChanges, changeablePropertiesOf, partiesOf } from './apply.ts';
import { MERGE_CHILDREN, mergeKeyOf, type Precondition } from './preconditions.ts';
import { Commit }                             from './commit.ts';
import { POIError, required }                 from '../errors.ts';


// Deterministic three-way merge of roaming network versions and commits (SPECIFICATION.md section 5.3), ported from
// RoamingNetwork.Merge.cs and RoamingNetworkHistory.cs of WWCP_POI3: every server holding the same commits calculates the
// exact same merge change set, merged version, ETags, and merge commit identification, or the same conflicts.


/** The JSON-LD context of a merge conflict. */
export const MERGE_CONFLICT_CONTEXT = CONTEXT_PREFIX + 'roamingNetwork/mergeConflict/v1';

/** The property of a conflict marker inside a virtual merge base (`@conflict`). */
export const CONFLICT_MARKER_PROPERTY = '@conflict';

/** Kinds of deterministic three-way merge conflicts (SPECIFICATION.md section 5.3). */
export type MergeConflictKind =
    | 'DifferentValues'
    | 'DeleteModify'
    | 'AddAdd'
    | 'Moved'
    | 'InvalidResult'
    | 'Precondition'
    | 'RevokedKey';

/** A conflict preventing two concurrent versions or commits from merging automatically (5.3). */
export interface MergeConflict {
    readonly kind:           MergeConflictKind;
    readonly entityType:     string;
    readonly entityId:       string;
    readonly propertyName?:  string;
    readonly base?:          JSONValue;
    readonly left?:          JSONValue;
    readonly right?:         JSONValue;
    readonly description:    string;
}

/** Serializes a {@link MergeConflict} to JSON (`RoamingNetworkMergeConflict.ToJSON`). */
export function mergeConflictToJSON(conflict: MergeConflict, embedded = false): JSONObject {

    const json: JSONObject = {};

    if (!embedded)
        json['@context'] = MERGE_CONFLICT_CONTEXT;

    json['kind']       = conflict.kind;
    json['entityType'] = conflict.entityType;
    json['entityId']   = conflict.entityId;

    if (conflict.propertyName !== undefined)
        json['propertyName'] = conflict.propertyName;

    if (conflict.base !== undefined)
        json['base'] = clone(conflict.base);

    if (conflict.left !== undefined)
        json['left'] = clone(conflict.left);

    if (conflict.right !== undefined)
        json['right'] = clone(conflict.right);

    json['description'] = conflict.description;

    return json;

}

/** Outcome of merging two versions or two commits. */
export type MergeResult =
    | {
        readonly status:     'merged';
        readonly network:    RoamingNetwork;
        readonly changeSet:  ChangeSet;
        readonly commit?:    Commit;
      }
    | {
        readonly status:     'conflict';
        readonly conflicts:  readonly MergeConflict[];
      };


/**
 * Pure canonical commit order (SPECIFICATION.md section 5.3): higher `revision` first, then lexicographically lower
 * commit `@id` (`ordinal`).
 */
export function isCanonicalCommitOrder(left: Commit, right: Commit): boolean {
    if (left.revision !== right.revision)
        return left.revision > right.revision;
    return ordinal(left.id, right.id) <= 0;
}

/**
 * Deterministic identification of the change set of a merge commit (`RoamingNetworkHistory.MergeChangeSetId`, 5.3):
 * `'merge-'` followed by the first 32 lowercase hex digits of `SHA-256("<leftCommitId>+<rightCommitId>")`.
 */
export function mergeChangeSetId(leftCommitId: string, rightCommitId: string): string {
    return MERGE_CHANGE_SET_ID_PREFIX + toHex(hash('sha256', utf8(`${leftCommitId}+${rightCommitId}`))).slice(0, 32);
}


interface MergeParentRef {
    readonly key:   string;
    readonly type:  string;
    readonly id:    string;
}

interface MergeEntity {
    readonly key:     string;
    readonly type:    string;
    readonly id:      string;
    readonly parent:  MergeParentRef | undefined;
    readonly own:     JSONObject;
    readonly full:    JSONObject;
}

const UNIQUE_IN_PARENT = new Set([ 'ChargingStationModel', 'EnergyMeterModel' ]);
const WHOLE_PROPERTIES = new Set([ 'signingKeys', 'identityKeys', 'signingKeyCertificates', 'templateIds', 'treeHashAlgorithms', 'urls' ]);

const sameOptional = (left: JSONValue | undefined, right: JSONValue | undefined): boolean =>
    left === undefined ? right === undefined : right !== undefined && sameValue(left, right);


/** Flattens a roaming network version into addressable entities in JSON order, parents before children (`Flatten`). */
function flatten(network: RoamingNetwork): Map<string, MergeEntity> {

    const entities = new Map<string, MergeEntity>();

    const walk = (type: string, id: string, parent: MergeParentRef | undefined, json: JSONObject): void => {

        const key      = mergeKeyOf(type, id, parent?.key);
        const children = MERGE_CHILDREN[type] ?? [];
        const own      = without(clone(json), '@id', 'lastChange', 'eTags', ...children.map(([ prop ]) => prop));
        const full     = type === 'RoamingNetwork' ? without(json, 'eTags') : json;

        entities.set(key, { key, type, id, parent, own, full });

        const here: MergeParentRef = { key, type, id };

        for (const [ prop, childType ] of children) {
            const raw = get(json, prop);
            const list = isObject(raw) ? [ raw ] : isArray(raw) ? raw.filter(isObject) : [];
            for (const child of list)
                walk(childType, asText(child['@id']), here, child);
        }

    };

    walk('RoamingNetwork', network.id, undefined, network.content);

    return entities;

}


/** Conflict marker of a virtual merge base: `{ "@conflict": { base?, left?, right? } }`. */
function conflictMarker(base: JSONValue | undefined, left: JSONValue | undefined, right: JSONValue | undefined): JSONObject {

    const inner: JSONObject = {};

    if (base !== undefined)
        inner['base'] = clone(base);

    if (left !== undefined)
        inner['left'] = clone(left);

    if (right !== undefined)
        inner['right'] = clone(right);

    return { [CONFLICT_MARKER_PROPERTY]: inner };

}

const isConflicted = (entity: MergeEntity | undefined): boolean =>
    entity !== undefined && get(entity.own, CONFLICT_MARKER_PROPERTY) !== undefined;

function tryMergePropertyElements(
    property: string,
    base:     JSONValue | undefined,
    left:     JSONValue | undefined,
    right:    JSONValue | undefined
): { readonly merged: true; readonly value: JSONValue | undefined } | { readonly merged: false } {

    if (WHOLE_PROPERTIES.has(property))
        return { merged: false };

    return tryMergeElements(property, base, left, right);

}


/**
 * A merge base of two versions: either the entities of a single common ancestor (`MergeBase.of`) or the recursive virtual
 * merge base of multiple common ancestors with `@conflict` markers (`MergeBase.virtual`, 5.3).
 */
export class MergeBase {

    private constructor(internalEntities: Map<string, MergeEntity>) {
        this.entities = internalEntities;
    }

    /** Internal flattened entity map. */
    public readonly entities: ReadonlyMap<string, MergeEntity>;

    /** Creates a merge base from a single common ancestor version. */
    public static of(version: RoamingNetwork): MergeBase {
        return new MergeBase(flatten(version));
    }

    /** Creates a virtual merge base from two common ancestors and their own merge base, placing `@conflict` markers on conflicts. */
    public static virtual(base: MergeBase, left: MergeBase, right: MergeBase): MergeBase {
        return new MergeBase(mergeVirtual(base.entities, left.entities, right.entities));
    }

}


function mergeVirtual(
    base:  ReadonlyMap<string, MergeEntity>,
    left:  ReadonlyMap<string, MergeEntity>,
    right: ReadonlyMap<string, MergeEntity>
): Map<string, MergeEntity> {

    const unchanged = (entity: MergeEntity, baseEntity: MergeEntity): boolean =>
        entity.parent?.key === baseEntity.parent?.key && sameValue(entity.own, baseEntity.own);

    const conflicted = (
        entity:      MergeEntity,
        baseEntity:  MergeEntity | undefined,
        leftEntity:  MergeEntity | undefined,
        rightEntity: MergeEntity | undefined
    ): MergeEntity => {
        const own = conflictMarker(baseEntity?.own, leftEntity?.own, rightEntity?.own);
        return { key: entity.key, type: entity.type, id: entity.id, parent: entity.parent, own, full: own };
    };

    const entities = new Map<string, MergeEntity>();
    const keys     = [ ...left.keys(), ...[ ...right.keys() ].filter(key => !left.has(key)) ];

    for (const key of keys) {

        const b = base.get(key);
        const l = left.get(key);
        const r = right.get(key);

        if (l === undefined || r === undefined) {
            const one = required(l ?? r, 'entity');
            if (b === undefined)
                entities.set(key, one);
            else if (!unchanged(one, b))
                entities.set(key, conflicted(one, b, l, r));
            continue;
        }

        if (l.parent?.key !== r.parent?.key) {
            entities.set(
                key,
                b !== undefined && unchanged(l, b) ? r
              : b !== undefined && unchanged(r, b) ? l
              :                                      conflicted(l, b, l, r)
            );
            continue;
        }

        if (isConflicted(b)) {
            entities.set(key, sameValue(l.own, r.own) ? l : conflicted(l, b, l, r));
            continue;
        }

        const own: JSONObject = {};
        const propertyNames   = [ ...new Set([
            ...Object.keys(l.own),
            ...Object.keys(r.own),
            ...(b === undefined ? [] : Object.keys(b.own)),
        ]) ];

        for (const prop of propertyNames) {

            const bv = b === undefined ? undefined : get(b.own, prop);
            const lv = get(l.own, prop);
            const rv = get(r.own, prop);

            let value: JSONValue | undefined;

            if (sameOptional(lv, rv) || sameOptional(rv, bv))
                value = lv;
            else if (sameOptional(lv, bv))
                value = rv;
            else if (b !== undefined) {
                const elemMerged = tryMergePropertyElements(prop, bv, lv, rv);
                value = elemMerged.merged ? elemMerged.value : conflictMarker(bv, lv, rv);
            }
            else
                value = conflictMarker(bv, lv, rv);

            if (value !== undefined)
                set(own, prop, clone(value));

        }

        entities.set(key, { key: l.key, type: l.type, id: l.id, parent: l.parent, own, full: own });

    }

    return entities;

}


function sameSubtree(
    entity:      MergeEntity,
    baseEntity:  MergeEntity,
    version:     ReadonlyMap<string, MergeEntity>,
    baseVersion: ReadonlyMap<string, MergeEntity>
): boolean {

    const subtree = (root: MergeEntity, map: ReadonlyMap<string, MergeEntity>): Map<string, MergeEntity> => {
        const result = new Map<string, MergeEntity>();
        for (const candidate of map.values()) {
            let parent = candidate.parent;
            while (parent !== undefined) {
                if (parent.key === root.key) {
                    result.set(candidate.key, candidate);
                    break;
                }
                parent = map.get(parent.key)?.parent;
            }
        }
        return result;
    };

    if (!sameValue(entity.own, baseEntity.own))
        return false;

    const currentSubtree = subtree(entity, version);
    const baseSubtree    = subtree(baseEntity, baseVersion);

    if (currentSubtree.size !== baseSubtree.size)
        return false;

    for (const [ key, item ] of currentSubtree) {
        const baseItem = baseSubtree.get(key);
        if (baseItem === undefined || item.parent?.key !== baseItem.parent?.key || !sameValue(item.own, baseItem.own))
            return false;
    }

    return true;

}


function propertyChanges(
    entityType: string,
    entityId:   string,
    property:   string,
    oldValue:   JSONValue | undefined,
    newValue:   JSONValue | undefined
): Change[] {

    if (WHOLE_PROPERTIES.has(property))
        return [
            newValue !== undefined
                ? buildChange({ kind: 'UpdateProperty', entityType, entityId, propertyName: property, newValue: clone(newValue) })
                : buildChange({ kind: 'RemoveProperty', entityType, entityId, propertyName: property }),
        ];

    return diffElements(entityType, entityId, property, oldValue, newValue).map(change => buildChange({
        kind:        change.kind,
        entityType:  change.entityType,
        entityId:    change.entityId,
        ...(change.propertyName     === undefined ? {} : { propertyName:     change.propertyName }),
        ...(change.newValue         === undefined ? {} : { newValue:         change.newValue }),
        ...(change.parentEntityType === undefined ? {} : { parentEntityType: change.parentEntityType }),
        ...(change.parentEntityId   === undefined ? {} : { parentEntityId:   change.parentEntityId }),
        ...(change.elementPath      === undefined ? {} : { elementPath:      change.elementPath }),
    }));

}


function mergeChanges(
    base:      ReadonlyMap<string, MergeEntity>,
    left:      ReadonlyMap<string, MergeEntity>,
    right:     ReadonlyMap<string, MergeEntity>,
    conflicts: MergeConflict[]
): Change[] {

    const adds:     Change[] = [];
    const updates:  Change[] = [];
    const replaces: Change[] = [];
    const removes:  Change[] = [];

    const added    = new Set<string>();
    const removed  = new Set<string>();
    const replaced = new Set<string>();

    const addConflict = (
        kind:         MergeConflictKind,
        entity:       MergeEntity,
        propertyName: string | undefined,
        baseValue:    JSONValue | undefined,
        leftValue:    JSONValue | undefined,
        rightValue:   JSONValue | undefined,
        description:  string
    ): void => {
        conflicts.push({
            kind,
            entityType: entity.type,
            entityId:   entity.id,
            ...(propertyName === undefined ? {} : { propertyName }),
            ...(baseValue    === undefined ? {} : { base:  clone(baseValue) }),
            ...(leftValue    === undefined ? {} : { left:  clone(leftValue) }),
            ...(rightValue   === undefined ? {} : { right: clone(rightValue) }),
            description,
        });
    };

    const underAny = (entity: MergeEntity, keys: ReadonlySet<string>, version: ReadonlyMap<string, MergeEntity>): boolean => {
        let parent = entity.parent;
        while (parent !== undefined) {
            if (keys.has(parent.key))
                return true;
            parent = version.get(parent.key)?.parent;
        }
        return false;
    };

    const parentType = (entity: MergeEntity): string | undefined =>
        entity.parent?.type === 'RoamingNetwork' ? undefined : entity.parent?.type;

    const parentId = (entity: MergeEntity, version: ReadonlyMap<string, MergeEntity>): string | undefined =>
        entity.parent === undefined ? undefined : (version.get(entity.parent.key)?.id ?? entity.parent.id);

    const removal = (entity: MergeEntity, version: ReadonlyMap<string, MergeEntity>): Change => {
        const pType = UNIQUE_IN_PARENT.has(entity.type) ? parentType(entity) : undefined;
        const pId   = UNIQUE_IN_PARENT.has(entity.type) ? parentId(entity, version) : undefined;
        return buildChange({
            kind:       'Remove',
            entityType: entity.type,
            entityId:   entity.id,
            ...(pType !== undefined && pId !== undefined ? { parentEntityType: pType, parentEntityId: pId } : {}),
        });
    };

    const inParent = (change: Change, entity: MergeEntity, version: ReadonlyMap<string, MergeEntity>): Change => {
        const pType = UNIQUE_IN_PARENT.has(entity.type) ? parentType(entity) : undefined;
        const pId   = UNIQUE_IN_PARENT.has(entity.type) ? parentId(entity, version) : undefined;
        if (pType === undefined || pId === undefined)
            return change;
        return buildChange({
            kind:             change.kind,
            entityType:       change.entityType,
            entityId:         change.entityId,
            parentEntityType: pType,
            parentEntityId:   pId,
            ...(change.propertyName === undefined ? {} : { propertyName: change.propertyName }),
            ...(change.oldValue     === undefined ? {} : { oldValue:     change.oldValue }),
            ...(change.newValue     === undefined ? {} : { newValue:     change.newValue }),
            ...(change.elementPath  === undefined ? {} : { elementPath:  change.elementPath }),
        });
    };

    const addEntity = (entity: MergeEntity, version: ReadonlyMap<string, MergeEntity>): Change => {
        const pType = parentType(entity);
        const pId   = parentId(entity, version);
        return buildChange({
            kind:       'Add',
            entityType: entity.type,
            entityId:   entity.id,
            newValue:   clone(entity.full),
            ...(pType !== undefined && pId !== undefined ? { parentEntityType: pType, parentEntityId: pId } : {}),
        });
    };

    const keys = [
        ...left.keys(),
        ...[ ...right.keys() ].filter(key => !left.has(key)),
        ...[ ...base.keys()  ].filter(key => !left.has(key) && !right.has(key)),
    ];

    for (const key of keys) {

        const b = base.get(key);
        const l = left.get(key);
        const r = right.get(key);

        if (l === undefined && r === undefined)
            continue;

        if (l === undefined) {
            const rightEntity = required(r, 'right entity');

            if (b === undefined) {
                if (rightEntity.parent !== undefined &&
                    !((left.has(rightEntity.parent.key) && !removed.has(rightEntity.parent.key)) || added.has(rightEntity.parent.key))) {
                    addConflict(
                        'DeleteModify', rightEntity, undefined, undefined, undefined, rightEntity.full,
                        `The right version adds the ${rightEntity.type} '${rightEntity.id}' to the ${rightEntity.parent.type} '${rightEntity.parent.id}' the left version removed!`
                    );
                    continue;
                }

                added.add(key);

                if (!underAny(rightEntity, added, right))
                    adds.push(addEntity(rightEntity, right));

                continue;
            }

            if (rightEntity.parent?.key !== b.parent?.key || !sameValue(rightEntity.own, b.own))
                addConflict(
                    'DeleteModify', rightEntity, undefined, b.full, undefined, rightEntity.full,
                    `The left version removed the ${rightEntity.type} '${rightEntity.id}' the right version changed!`
                );

            continue;
        }

        if (r === undefined) {
            if (b === undefined) {
                if (underAny(l, removed, left) && l.parent !== undefined)
                    addConflict(
                        'DeleteModify', l, undefined, undefined, l.full, undefined,
                        `The left version adds the ${l.type} '${l.id}' to the ${l.parent.type} '${l.parent.id}' the right version removed!`
                    );
                continue;
            }

            if (l.parent?.key !== b.parent?.key || !sameValue(l.own, b.own)) {
                addConflict(
                    'DeleteModify', l, undefined, b.full, l.full, undefined,
                    `The right version removed the ${l.type} '${l.id}' the left version changed!`
                );
                continue;
            }

            removed.add(key);

            if (!underAny(l, removed, left))
                removes.push(removal(l, left));

            continue;
        }

        if (underAny(l, replaced, left) || underAny(r, replaced, right))
            continue;

        if (l.parent?.key !== r.parent?.key) {
            if (b !== undefined && l.parent?.key === b.parent?.key && sameSubtree(l, b, left, base)) {
                replaced.add(key);
                replaces.push(removal(l, left));
                replaces.push(addEntity(r, right));
                continue;
            }

            if (b !== undefined && r.parent?.key === b.parent?.key && sameValue(r.own, b.own))
                continue;

            addConflict(
                'Moved', l, undefined, b?.full, l.full, r.full,
                `The ${l.type} '${l.id}' is under different parents!`
            );
            continue;
        }

        if (isConflicted(b)) {
            if (!sameValue(l.own, r.own))
                addConflict(
                    'DifferentValues', l, undefined, b?.own, l.own, r.own,
                    `The common ancestors of both versions conflict at the ${l.type} '${l.id}', and the versions have it differently!`
                );
            continue;
        }

        const target        = clone(l.own);
        let   conflicting   = false;
        const propertyNames = [ ...new Set([
            ...Object.keys(l.own),
            ...Object.keys(r.own),
            ...(b === undefined ? [] : Object.keys(b.own)),
        ]) ];

        for (const prop of propertyNames) {

            const bv = b === undefined ? undefined : get(b.own, prop);
            const lv = get(l.own, prop);
            const rv = get(r.own, prop);

            if (sameOptional(lv, rv) || sameOptional(rv, bv))
                continue;

            if (sameOptional(lv, bv)) {
                if (rv === undefined)
                    unset(target, prop);
                else
                    set(target, prop, clone(rv));
                continue;
            }

            if (b !== undefined) {
                const elemMerged = tryMergePropertyElements(prop, bv, lv, rv);
                if (elemMerged.merged) {
                    if (elemMerged.value === undefined)
                        unset(target, prop);
                    else
                        set(target, prop, elemMerged.value);
                    continue;
                }
            }

            conflicting = true;

            addConflict(
                b === undefined ? 'AddAdd' : 'DifferentValues',
                l, prop, bv, lv, rv,
                b === undefined
                    ? `Both versions added the ${l.type} '${l.id}', with different values of '${prop}'!`
                    : `Both versions changed '${prop}' of the ${l.type} '${l.id}' differently!`
            );

        }

        if (conflicting || sameValue(target, l.own))
            continue;

        const differing = [ ...new Set([ ...Object.keys(target), ...Object.keys(l.own) ]) ].
                              filter(prop => !sameOptional(get(target, prop), get(l.own, prop)));

        const changeable = changeablePropertiesOf(l.type);

        if (differing.every(prop => changeable.has(prop))) {
            for (const prop of differing)
                for (const change of propertyChanges(l.type, l.id, prop, get(l.own, prop), get(target, prop)))
                    updates.push(inParent(change, l, left));
            continue;
        }

        if (b !== undefined && l.type !== 'RoamingNetwork' && l.type !== 'RoamingNetworkOperator' && sameValue(target, r.own) && sameSubtree(l, b, left, base)) {
            replaced.add(key);
            replaces.push(removal(l, left));
            replaces.push(addEntity(r, right));
            continue;
        }

        const firstUnchangeable = differing.find(prop => !changeable.has(prop));
        addConflict(
            'DifferentValues', l, firstUnchangeable, b?.own, l.own, r.own,
            `The ${l.type} '${l.id}' can not be merged property by property!`
        );

    }

    return [ ...adds, ...updates, ...replaces, ...removes ];

}


/**
 * Merges `right` into `left` against `base` (either a `RoamingNetwork` or a virtual `MergeBase`, 5.3), returning the
 * merged `RoamingNetwork` and unsigned merge `ChangeSet` (with `@id = changeSetId`), or the `MergeConflict`s.
 */
export function tryMergeVersions(
    base:        RoamingNetwork | MergeBase,
    left:        RoamingNetwork,
    right:       RoamingNetwork,
    changeSetId: string
): MergeResult {

    const mergeBase = base instanceof MergeBase ? base : MergeBase.of(base);
    const conflicts: MergeConflict[] = [];
    const changes   = mergeChanges(mergeBase.entities, flatten(left), flatten(right), conflicts);

    if (conflicts.length > 0)
        return { status: 'conflict', conflicts };

    const leftLast  = timestampOf(asText(get(left.content,  'lastChange'))) ?? 0;
    const rightLast = timestampOf(asText(get(right.content, 'lastChange'))) ?? 0;
    const createdAt = Math.max(leftLast, rightLast);

    try {
        const merged = applyMergeChanges(left, changes, changeSetId, createdAt);
        return { status: 'merged', network: merged.network, changeSet: merged.changeSet };
    }
    catch (e) {
        return {
            status:    'conflict',
            conflicts: [ {
                kind:        'InvalidResult',
                entityType:  'RoamingNetwork',
                entityId:    left.id,
                description: e instanceof Error ? e.message : String(e),
            } ],
        };
    }

}


// Commit DAG ancestry, precondition conflicts, and revoked-key conflicts (RoamingNetworkHistory.cs)


export interface CommonAncestry {
    readonly best:       readonly Commit[];
    readonly leftOnly:   ReadonlySet<string>;
    readonly rightOnly:  ReadonlySet<string>;
}

/**
 * Finds the best common ancestors of `leftId` and `rightId` and the commits exclusive to each branch by walking held
 * commits in descending `revision` order (`CommonAncestryOf` of `RoamingNetworkHistory.cs`).
 */
export function commonAncestryOf(
    commitsById: ReadonlyMap<string, Commit>,
    leftId:      string,
    rightId:     string
): CommonAncestry {

    const LEFT_FLAG  = 1;
    const RIGHT_FLAG = 2;
    const BOTH       = LEFT_FLAG | RIGHT_FLAG;
    const STALE      = 4;

    const best: Commit[]    = [];
    const leftOnly          = new Set<string>();
    const rightOnly         = new Set<string>();
    const flags             = new Map<string, number>();
    const queue: Commit[]   = [];
    let   nonStale          = 0;

    const enqueue = (commit: Commit): void => {
        const at = queue.findIndex(item => item.revision < commit.revision);
        if (at < 0)
            queue.push(commit);
        else
            queue.splice(at, 0, commit);
    };

    const reach = (commitId: string, newFlags: number): void => {

        const commit = commitsById.get(commitId);
        if (commit === undefined)
            return;

        const before = flags.get(commitId);

        if (before !== undefined) {
            if ((before & STALE) === 0 && (newFlags & STALE) !== 0)
                nonStale -= 1;
            flags.set(commitId, before | newFlags);
        }
        else {
            flags.set(commitId, newFlags);
            enqueue(commit);
            if ((newFlags & STALE) === 0)
                nonStale += 1;
        }

    };

    reach(leftId,  LEFT_FLAG);
    reach(rightId, RIGHT_FLAG);

    while (nonStale > 0 && queue.length > 0) {

        const commit = queue.shift();
        if (commit === undefined)
            break;

        let commitFlags = flags.get(commit.id) ?? 0;

        if ((commitFlags & STALE) === 0) {
            nonStale -= 1;
            if (commitFlags === BOTH) {
                best.push(commit);
                commitFlags |= STALE;
            }
            else if (commitFlags === LEFT_FLAG)
                leftOnly.add(commit.id);
            else
                rightOnly.add(commit.id);
        }

        for (const parentId of commit.parentIds)
            reach(parentId, commitFlags);

    }

    best.sort((a, b) => a.id === b.id ? 0 : isCanonicalCommitOrder(a, b) ? -1 : 1);

    return { best, leftOnly, rightOnly };

}


const MAX_MERGE_BASE_DEPTH = 16;

/** Resolves the `MergeBase` of `leftId` and `rightId` recursively across criss-cross merges (`TryGetMergeBase`). */
export function resolveMergeBase(
    commitsById:  ReadonlyMap<string, Commit>,
    versionsById: ReadonlyMap<string, RoamingNetwork>,
    leftId:       string,
    rightId:      string,
    best?:        readonly Commit[],
    depth         = 0
): MergeBase {

    const ancestors = best ?? commonAncestryOf(commitsById, leftId, rightId).best;
    const first     = ancestors[0];

    if (first === undefined)
        throw new POIError(`The commits '${leftId}' and '${rightId}' have no common ancestor here!`);

    const firstVersion = versionsById.get(first.id);
    if (firstVersion === undefined)
        throw new POIError(`The version of the commit '${first.id}' is not held here!`);

    let virtualBase = MergeBase.of(firstVersion);

    if (ancestors.length > 1 && depth > MAX_MERGE_BASE_DEPTH)
        throw new POIError(`The merge base of the commits '${leftId}' and '${rightId}' is too deeply nested!`);

    for (const other of ancestors.slice(1)) {
        const innerBase    = resolveMergeBase(commitsById, versionsById, first.id, other.id, undefined, depth + 1);
        const otherVersion = versionsById.get(other.id);
        if (otherVersion === undefined)
            throw new POIError(`The version of the commit '${other.id}' is not held here!`);
        virtualBase = MergeBase.virtual(innerBase, virtualBase, MergeBase.of(otherVersion));
    }

    return virtualBase;

}


/** Preconditions of one branch broken by the other branch since `mergeBase` (`RoamingNetwork.BrokenPreconditions`). */
export function brokenPreconditionsAgainstBase(
    preconditions: readonly Precondition[],
    mergeBase:     MergeBase,
    other:         RoamingNetwork
): Array<{ readonly precondition: Precondition; readonly what: string }> {

    if (preconditions.length === 0)
        return [];

    const otherEntities = flatten(other);
    const compared      = new Set<string>();
    const broken: Array<{ readonly precondition: Precondition; readonly what: string }> = [];

    for (const precondition of preconditions) {

        const key = mergeKeyOf(precondition.entityType, precondition.entityId);
        if (compared.has(key))
            continue;
        compared.add(key);

        const before = mergeBase.entities.get(key);
        const after  = otherEntities.get(key);

        if (after === undefined)
            broken.push({ precondition, what: 'removed it' });
        else if (before === undefined || !sameValue(before.full, after.full))
            broken.push({ precondition, what: 'changed it' });

    }

    return broken;

}


function brokenPreconditionConflicts(
    ancestry:     CommonAncestry,
    commitsById:  ReadonlyMap<string, Commit>,
    mergeBase:    MergeBase,
    leftVersion:  RoamingNetwork,
    rightVersion: RoamingNetwork
): MergeConflict[] {

    const conflicts: MergeConflict[] = [];

    const check = (branchOnly: ReadonlySet<string>, other: RoamingNetwork, otherName: string): void => {

        for (const commitId of [ ...branchOnly ].sort(ordinal)) {

            const rawChangeSet = commitsById.get(commitId)?.changeSet;
            if (rawChangeSet === undefined)
                continue;

            const changeSet = ChangeSet.parse(rawChangeSet);
            if (changeSet.preconditions.length === 0)
                continue;

            for (const { precondition, what } of brokenPreconditionsAgainstBase(changeSet.preconditions, mergeBase, other))
                conflicts.push({
                    kind:        'Precondition',
                    entityType:  precondition.entityType,
                    entityId:    precondition.entityId,
                    description: `The change set '${changeSet.id}' requires the ${precondition.entityType} '${precondition.entityId}' to have the ETag ${etagToText(precondition.eTag)}, but the ${otherName} version ${what} since their common ancestor!`,
                });

        }

    };

    check(ancestry.rightOnly, leftVersion,  'left');
    check(ancestry.leftOnly,  rightVersion, 'right');

    return conflicts;

}


interface KeyedParty {
    readonly key:           string;
    readonly type:          string;
    readonly id:            string;
    readonly signingKeys:   readonly POIPublicKey[];
    readonly identityKeys:  readonly POIPublicKey[];
}

function allPartiesOf(network: RoamingNetwork): Map<string, KeyedParty> {

    const map = new Map<string, KeyedParty>();

    if (network.operator !== undefined) {
        const key = mergeKeyOf('RoamingNetworkOperator', network.operator.id);
        map.set(key, {
            key,
            type:         'RoamingNetworkOperator',
            id:           network.operator.id,
            signingKeys:  network.operator.signingKeys,
            identityKeys: network.operator.identityKeys,
        });
    }

    for (const party of partiesOf(network).values()) {
        const key = mergeKeyOf(party.type, party.id);
        map.set(key, {
            key,
            type:         party.type,
            id:           party.id,
            signingKeys:  party.signingKeys,
            identityKeys: party.identityKeys,
        });
    }

    return map;

}

const describeParty = (type: string, id: string): string =>
    type === 'RoamingNetworkOperator'
        ? (id.length > 0 ? `the roaming network operator '${id}'` : 'the roaming network operator, of which this roaming network has none')
        : `the ${type} '${id}'`;


function revokedKeyOf(
    changeSet: ChangeSet,
    other:     RoamingNetwork,
    otherName: string,
    bases:     readonly RoamingNetwork[]
): { readonly entityType: string; readonly entityId: string; readonly description: string } | undefined {

    const otherLast   = timestampOf(asText(get(other.content, 'lastChange'))) ?? 0;
    const at          = Math.max(changeSet.createdAt, otherLast);
    const otherMap    = allPartiesOf(other);
    const baseMaps    = bases.map(allPartiesOf);

    for (const signature of changeSet.signatures)
        for (const baseMap of baseMaps)
            for (const party of baseMap.values())
                for (const [ kind, keys ] of [ [ 'signing', party.signingKeys ], [ 'identity', party.identityKeys ] ] as const) {

                    if (!keys.some(k => k.id === signature.keyId))
                        continue;

                    const otherParty = otherMap.get(party.key);
                    if (otherParty === undefined)
                        continue;

                    const otherKeys = kind === 'signing' ? otherParty.signingKeys : otherParty.identityKeys;
                    const otherKey  = otherKeys.find(k => k.id === signature.keyId);
                    const label     = describeParty(party.type, party.id);

                    if (otherKey === undefined)
                        return {
                            entityType:  party.type,
                            entityId:    party.id,
                            description: `The change set '${changeSet.id}' is signed by the key '${signature.keyId}' of ${label}, which the ${otherName} no longer names!`,
                        };

                    if (!otherKey.isValidAt(at))
                        return {
                            entityType:  party.type,
                            entityId:    party.id,
                            description: `The change set '${changeSet.id}' is signed by the key '${signature.keyId}' of ${label}, which is not valid in the ${otherName} at ${toTimestamp(at)}!`,
                        };

                }

    return undefined;

}


function revokedKeyConflicts(
    ancestry:     CommonAncestry,
    commitsById:  ReadonlyMap<string, Commit>,
    versionsById: ReadonlyMap<string, RoamingNetwork>,
    leftVersion:  RoamingNetwork,
    rightVersion: RoamingNetwork
): MergeConflict[] {

    const bases = ancestry.best.map(commit => {
        const v = versionsById.get(commit.id);
        if (v === undefined)
            throw new POIError(`The version of the commit '${commit.id}' is not held here!`);
        return v;
    });

    const conflicts: MergeConflict[] = [];

    const check = (branchOnly: ReadonlySet<string>, other: RoamingNetwork, otherName: string): void => {
        for (const commitId of [ ...branchOnly ].sort(ordinal)) {
            const commit = commitsById.get(commitId);
            if (commit?.parentIds.length !== 1 || commit.changeSet === undefined)
                continue;
            const revoked = revokedKeyOf(ChangeSet.parse(commit.changeSet), other, otherName, bases);
            if (revoked !== undefined)
                conflicts.push({
                    kind:        'RevokedKey',
                    entityType:  revoked.entityType,
                    entityId:    revoked.entityId,
                    description: revoked.description,
                });
        }
    };

    check(ancestry.rightOnly, leftVersion,  'left version');
    check(ancestry.leftOnly,  rightVersion, 'right version');

    return conflicts;

}


/**
 * Merges two commits in a held commit DAG (`RoamingNetworkHistory.TryMerge`, 5.3): orders their parents canonically,
 * resolves their recursive `MergeBase`, checks branch preconditions and revoked keys, merges their versions, and builds
 * the unsigned merge `Commit`.
 */
export function tryMergeCommits(
    commitsById:  ReadonlyMap<string, Commit>,
    versionsById: ReadonlyMap<string, RoamingNetwork>,
    commitA:      Commit,
    commitB:      Commit
): MergeResult {

    const [ left, right ] = isCanonicalCommitOrder(commitA, commitB) ? [ commitA, commitB ] : [ commitB, commitA ];

    const leftVersion  = versionsById.get(left.id);
    const rightVersion = versionsById.get(right.id);

    if (leftVersion === undefined || rightVersion === undefined)
        throw new POIError(`Both commits '${left.id}' and '${right.id}' must have held versions!`);

    try {

        const ancestry  = commonAncestryOf(commitsById, left.id, right.id);
        const mergeBase = resolveMergeBase(commitsById, versionsById, left.id, right.id, ancestry.best);

        const broken = brokenPreconditionConflicts(ancestry, commitsById, mergeBase, leftVersion, rightVersion);
        if (broken.length > 0)
            return { status: 'conflict', conflicts: broken };

        const revoked = revokedKeyConflicts(ancestry, commitsById, versionsById, leftVersion, rightVersion);
        if (revoked.length > 0)
            return { status: 'conflict', conflicts: revoked };

        const merged = tryMergeVersions(mergeBase, leftVersion, rightVersion, mergeChangeSetId(left.id, right.id));
        if (merged.status === 'conflict')
            return merged;

        const commit = Commit.merge(left, right, merged.changeSet, merged.network);

        return { status: 'merged', network: merged.network, changeSet: merged.changeSet, commit };

    }
    catch (e) {
        return {
            status:    'conflict',
            conflicts: [ {
                kind:        'InvalidResult',
                entityType:  'RoamingNetwork',
                entityId:    leftVersion.id,
                description: e instanceof Error ? e.message : String(e),
            } ],
        };
    }

}
