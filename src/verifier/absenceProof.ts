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

import { ordinal }                                  from '../json/canonical.ts';
import { clone, get, isArray, isObject, set, type JSONObject, type JSONValue } from '../json/value.ts';
import { toHex }                                    from '../encoding/text.ts';
import { auditPath }                                from '../merkle.ts';
import type { HashAlgorithm }                       from '../crypto/hash.ts';
import { etagToText, sameETag, type ETag }          from '../etags.ts';
import { CHILD_ARRAYS, entityDigest, skeleton, type TreeNodeKind } from '../network/tree.ts';
import type { RoamingNetwork }                      from '../network/roamingNetwork.ts';
import type { Attestation }                         from '../proofs/attestation.ts';
import { ChargingStationProof, PROOF_CONTEXT }      from '../proofs/stationProof.ts';
import { TrustContext }                             from '../proofs/trustContext.ts';
import type { TrustAnchor }                         from '../proofs/trustAnchor.ts';
import { POIError }                                 from '../errors.ts';


/** One ancestor step `(childArray, id)` from the `roamingNetwork` root down to a nested child array (SPECIFICATION.md 8.4, 14.12). */
export interface AbsencePathStep {
    readonly childArray: string;
    readonly id:         string;
}

/** How the non-inclusion of one target `@id` (or an absent ancestor) is proven in an ordinal-sorted child array. */
export type AbsenceProofForm =
    | 'empty-array'
    | 'complete-array'
    | 'before-first'
    | 'after-last'
    | 'between-adjacent';

/** Verified proof details for one target `@id`. */
export interface TargetAbsenceResolution {
    readonly targetId:   string;
    readonly proofForm:  AbsenceProofForm;
    readonly arraySize:  number;
    readonly lowerBound?: { readonly index: number; readonly id: string };
    readonly upperBound?: { readonly index: number; readonly id: string };
}

/** Non-inclusion of an ancestor entity along `path`, proving no nested child below it can exist. */
export interface ProvenAncestorAbsence {
    readonly stepIndex:  number;
    readonly childArray: string;
    readonly absentId:   string;
    readonly proofForm:  AbsenceProofForm;
    readonly arraySize:  number;
    readonly lowerBound?: { readonly index: number; readonly id: string };
    readonly upperBound?: { readonly index: number; readonly id: string };
}

/** Query describing the child array and target entity `@id`s whose absence is built or verified. */
export interface AbsenceProofQuery {
    readonly path?:      readonly AbsencePathStep[];
    readonly childArray: string;
    readonly targetIds:  readonly string[];
}

/** Result of `verifyAbsenceProof` / `verifyAbsenceProofAgainstETag` (SPECIFICATION.md 14.12). */
export interface VerifiedAbsenceProof {
    readonly roamingNetworkId: string;
    readonly trustSource:      'attestation' | 'checkpoint-etag';
    readonly rootETag:         ETag;
    readonly commitId:         string;
    readonly revision:         number;
    readonly path:             readonly AbsencePathStep[];
    readonly childArray:       string;
    readonly targetIds:        readonly string[];
    readonly absentAncestor?:  ProvenAncestorAbsence;
    readonly resolutions:      readonly TargetAbsenceResolution[];
}


function normalizeTargets(targetIds: readonly string[]): string[] {
    if (targetIds.length < 1 || targetIds.length > 16)
        throw new POIError('Absence proof targetIds must hold 1 to 16 distinct non-empty trimmed strings!');
    const seen = new Set<string>();
    for (const raw of targetIds) {
        if (typeof raw !== 'string' || raw.length === 0 || raw.trim() !== raw)
            throw new POIError('Absence proof targetIds must hold non-empty trimmed strings!');
        if (seen.has(raw))
            throw new POIError(`Duplicate targetId '${raw}' in absence proof query!`);
        seen.add(raw);
    }
    return [ ...seen ].sort(ordinal);
}

function normalizePath(path: readonly AbsencePathStep[] | undefined): AbsencePathStep[] {
    const steps = path ?? [];
    for (const step of steps) {
        if (typeof step.childArray !== 'string' || step.childArray.length === 0 ||
            typeof step.id !== 'string' || step.id.length === 0 || step.id.trim() !== step.id)
            throw new POIError('Invalid absence proof path step!');
    }
    return [ ...steps ];
}

export function boundingIndicesOf(sortedIds: readonly string[], targets: readonly string[]): number[] {
    const indices = new Set<number>();
    for (const target of targets) {
        let pos = 0;
        while (pos < sortedIds.length && ordinal(sortedIds[pos] ?? '', target) < 0)
            pos++;
        if (pos === 0)
            indices.add(0);
        else if (pos === sortedIds.length)
            indices.add(sortedIds.length - 1);
        else {
            indices.add(pos - 1);
            indices.add(pos);
        }
    }
    return [ ...indices ].sort((a, b) => a - b);
}

function partialChildArray(algorithm: HashAlgorithm,
                           children:  readonly JSONObject[],
                           childKind: TreeNodeKind,
                           leaves:    readonly { readonly index: number; readonly entity: JSONObject }[]): JSONObject {
    const leafHashes = children.map(child => entityDigest(child, childKind, algorithm));
    const ordered    = [ ...leaves ].sort((a, b) => a.index - b.index);
    return {
        '@size':   leafHashes.length,
        '@leaves': ordered.map(leaf => ({
            '@index':     leaf.index,
            '@auditPath': auditPath(algorithm, leafHashes, leaf.index).map(h => toHex(h)),
            '@entity':    leaf.entity,
        })),
    };
}

function buildPrunedAbsenceSubtree(fullEntity:      JSONObject,
                                   currentKind:     TreeNodeKind,
                                   algorithm:       HashAlgorithm,
                                   path:            readonly AbsencePathStep[],
                                   stepIndex:       number,
                                   finalChildArray: string,
                                   finalTargets:    readonly string[]): JSONObject {

    const allowed = CHILD_ARRAYS[currentKind];
    const result  = clone(skeleton(fullEntity, currentKind, algorithm));

    if (stepIndex < path.length) {
        const step      = path[stepIndex];
        const childKind = step === undefined ? undefined : allowed[step.childArray];
        if (step === undefined || childKind === undefined)
            throw new POIError(`Unknown child array '${step?.childArray ?? ''}' on kind '${currentKind}'!`);

        const rawChildren = get(fullEntity, step.childArray);
        if (rawChildren === undefined)
            return result;

        if (!isArray(rawChildren) || !rawChildren.every(isObject) || rawChildren.length === 0)
            return result;

        const idTexts  = rawChildren.map(c => { const v = get(c, '@id'); return typeof v === 'string' ? v : ''; });
        const foundIdx = idTexts.indexOf(step.id);

        if (foundIdx >= 0) {
            const targetChild = rawChildren[foundIdx];
            if (targetChild === undefined)
                throw new POIError('Internal child lookup error!');
            const childPruned = buildPrunedAbsenceSubtree(
                targetChild, childKind, algorithm, path, stepIndex + 1, finalChildArray, finalTargets
            );
            set(result, step.childArray, partialChildArray(algorithm, rawChildren, childKind, [ { index: foundIdx, entity: childPruned } ]));
            return result;
        }

        const boundIndices = boundingIndicesOf(idTexts, [ step.id ]);
        const boundLeaves  = boundIndices.map(idx => {
            const child = rawChildren[idx];
            if (child === undefined)
                throw new POIError('Internal bounding leaf error!');
            return { index: idx, entity: clone(skeleton(child, childKind, algorithm)) };
        });
        set(result, step.childArray, partialChildArray(algorithm, rawChildren, childKind, boundLeaves));
        return result;
    }

    const finalKind = allowed[finalChildArray];
    if (finalKind === undefined)
        throw new POIError(`Unknown target child array '${finalChildArray}' on kind '${currentKind}'!`);

    const rawFinal = get(fullEntity, finalChildArray);
    if (rawFinal === undefined)
        return result;

    if (!isArray(rawFinal) || !rawFinal.every(isObject) || rawFinal.length === 0)
        return result;

    const finalIds = rawFinal.map(c => { const v = get(c, '@id'); return typeof v === 'string' ? v : ''; });
    for (const target of finalTargets) {
        if (finalIds.includes(target))
            throw new POIError(`Target '${target}' is present in '${finalChildArray}' and cannot be proven absent!`);
    }

    const boundIndices = boundingIndicesOf(finalIds, finalTargets);
    const boundLeaves  = boundIndices.map(idx => {
        const child = rawFinal[idx];
        if (child === undefined)
            throw new POIError('Internal bounding leaf error!');
        return { index: idx, entity: clone(skeleton(child, finalKind, algorithm)) };
    });

    set(result, finalChildArray, partialChildArray(algorithm, rawFinal, finalKind, boundLeaves));
    return result;

}


/**
 * Builds a general `proof/v1` proving the absence of `query.targetIds` in `query.childArray` along `query.path`
 * (SPECIFICATION.md sections 8.4 and 14.12).
 */
export function buildAbsenceProof(network:       RoamingNetwork,
                                  commit:        { readonly id: string; readonly revision: number },
                                  query:         AbsenceProofQuery,
                                  options:       { hashAlgorithm?: HashAlgorithm; attestations?: readonly Attestation[] } = {}): ChargingStationProof {

    const hashAlgorithm  = options.hashAlgorithm ?? network.treeHashAlgorithms[0] ?? 'sha256';
    const path           = normalizePath(query.path);
    const targets        = normalizeTargets(query.targetIds);
    const roamingNetwork = buildPrunedAbsenceSubtree(network.effectiveContent, 'roamingNetwork', hashAlgorithm, path, 0, query.childArray, targets);
    const expectedETag   = network.effectiveTreeETag(hashAlgorithm);
    const matchingAtts   = (options.attestations ?? []).filter(a => sameETag(a.eTag, expectedETag));

    const json: JSONObject = {
        '@context':     PROOF_CONTEXT,
        hashAlgorithm,
        commitId:       commit.id,
        revision:       commit.revision,
        roamingNetwork,
        ...(matchingAtts.length > 0 ? { attestations: matchingAtts.map(a => a.json) } : {}),
    };

    const proof = ChargingStationProof.parse(json);
    const calc  = proof.calculate();
    if (!sameETag(calc.eTag, expectedETag))
        throw new POIError('Generated absence proof does not reconstruct the effectiveTree root!');

    return proof;

}


function resolveTargetAbsenceInForm(form:       JSONValue | undefined,
                                    targetId:   string,
                                    childArray: string): TargetAbsenceResolution {

    if (form === undefined)
        return { targetId, proofForm: 'empty-array', arraySize: 0 };

    if (isArray(form)) {
        if (form.length === 0)
            throw new POIError(`Complete child array '${childArray}' must not be an empty JSON array; empty arrays are omitted!`);

        let prev: string | undefined;
        for (const item of form) {
            if (!isObject(item))
                throw new POIError(`Complete child array '${childArray}' contains an entity without '@id'!`);
            const idVal = get(item, '@id');
            if (typeof idVal !== 'string' || idVal === '')
                throw new POIError(`Complete child array '${childArray}' contains an entity without '@id'!`);
            const id = idVal;
            if (prev !== undefined && ordinal(prev, id) >= 0)
                throw new POIError(`Complete child array '${childArray}' is not strictly sorted by '@id' in Unicode code-point order!`);
            if (id === targetId)
                throw new POIError(`Target '${targetId}' is present in complete child array '${childArray}'!`);
            prev = id;
        }

        return { targetId, proofForm: 'complete-array', arraySize: form.length };
    }

    if (!isObject(form))
        throw new POIError(`Invalid child array '${childArray}' form in proof!`);

    if (get(form, '@merkleRoot') !== undefined)
        throw new POIError(`Child array '${childArray}' is pruned ('@merkleRoot' only) and proves nothing about '${targetId}'!`);

    const sizeVal   = get(form, '@size');
    const leavesVal = get(form, '@leaves');
    if (typeof sizeVal !== 'number' || !Number.isSafeInteger(sizeVal) || sizeVal < 1 || !isArray(leavesVal) || leavesVal.length === 0)
        throw new POIError(`Partial child array '${childArray}' must carry '@size' >= 1 and non-empty '@leaves'!`);

    const parsedLeaves: { index: number; id: string }[] = [];
    let prevIdx = -1;
    let prevId: string | undefined;

    for (const leaf of leavesVal) {
        if (!isObject(leaf) || typeof get(leaf, '@index') !== 'number' || !isObject(get(leaf, '@entity')))
            throw new POIError(`Invalid leaf in partial child array '${childArray}'!`);
        const idx = Number(get(leaf, '@index'));
        const ent = get(leaf, '@entity') as JSONObject;
        const id  = get(ent, '@id');
        if (!Number.isSafeInteger(idx) || idx <= prevIdx || idx >= sizeVal || typeof id !== 'string' || id === '')
            throw new POIError(`Invalid leaf index or '@id' in partial child array '${childArray}'!`);
        if (prevId !== undefined && ordinal(prevId, id) >= 0)
            throw new POIError(`Leaves in partial child array '${childArray}' are not strictly ordered by '@id'!`);
        if (id === targetId)
            throw new POIError(`Target '${targetId}' is present at index ${String(idx)} in '${childArray}'!`);

        parsedLeaves.push({ index: idx, id });
        prevIdx = idx;
        prevId  = id;
    }

    const first = parsedLeaves.find(l => l.index === 0);
    if (first !== undefined && ordinal(targetId, first.id) < 0)
        return {
            targetId,
            proofForm:  'before-first',
            arraySize:  sizeVal,
            upperBound: { index: 0, id: first.id },
        };

    const last = parsedLeaves.find(l => l.index === sizeVal - 1);
    if (last !== undefined && ordinal(last.id, targetId) < 0)
        return {
            targetId,
            proofForm:  'after-last',
            arraySize:  sizeVal,
            lowerBound: { index: sizeVal - 1, id: last.id },
        };

    for (let i = 0; i + 1 < parsedLeaves.length; i++) {
        const left  = parsedLeaves[i];
        const right = parsedLeaves[i + 1];
        if (left !== undefined &&
            right?.index === left.index + 1 &&
            ordinal(left.id, targetId) < 0 &&
            ordinal(targetId, right.id) < 0) {
            return {
                targetId,
                proofForm:  'between-adjacent',
                arraySize:  sizeVal,
                lowerBound: { index: left.index,  id: left.id },
                upperBound: { index: right.index, id: right.id },
            };
        }
    }

    throw new POIError(`Partial child array '${childArray}' does not bound target '${targetId}' (missing adjacent index or boundary leaf)!`);

}

function findEntityInForm(form: JSONValue | undefined, id: string): JSONObject | undefined {
    if (form === undefined)
        return undefined;
    if (isArray(form))
        return form.filter(isObject).find(o => get(o, '@id') === id);
    if (isObject(form) && isArray(get(form, '@leaves'))) {
        for (const leaf of get(form, '@leaves') as readonly JSONValue[]) {
            if (isObject(leaf) && isObject(get(leaf, '@entity')) && get(get(leaf, '@entity') as JSONObject, '@id') === id)
                return get(leaf, '@entity') as JSONObject;
        }
    }
    return undefined;
}

function verifyAbsenceStructure(expectedRoamingNetworkId: string,
                                trustSource:              'attestation' | 'checkpoint-etag',
                                verifiedRootETag:         ETag,
                                proof:                    ChargingStationProof,
                                query:                    AbsenceProofQuery): VerifiedAbsenceProof {

    const rnId = get(proof.roamingNetwork, '@id');
    if (typeof rnId !== 'string' || rnId !== expectedRoamingNetworkId)
        throw new POIError(`Absence proof roamingNetwork '@id' does not match '${expectedRoamingNetworkId}'!`);

    const steps   = normalizePath(query.path);
    const targets = normalizeTargets(query.targetIds);

    let currentEntity: JSONObject   = proof.roamingNetwork;
    let currentKind:   TreeNodeKind = 'roamingNetwork';

    for (let s = 0; s < steps.length; s++) {
        const step = steps[s];
        const childKind: TreeNodeKind | undefined = step === undefined ? undefined : CHILD_ARRAYS[currentKind][step.childArray];
        if (step === undefined || childKind === undefined)
            throw new POIError(`Unknown child array '${step?.childArray ?? ''}' on kind '${currentKind}'!`);

        const form        = get(currentEntity, step.childArray);
        const foundEntity = findEntityInForm(form, step.id);

        if (foundEntity !== undefined) {
            currentEntity = foundEntity;
            currentKind   = childKind;
            continue;
        }

        const ancRes = resolveTargetAbsenceInForm(form, step.id, step.childArray);

        // Below the absent ancestor the query is still checked to its end, as WWCP_POI3 does: every remaining step a child
        // array of the kind before it, and the target child array one of the last kind.
        let walkKind: TreeNodeKind = childKind;
        for (let r = s + 1; r < steps.length; r++) {
            const next     = steps[r];
            const nextKind = next === undefined ? undefined : CHILD_ARRAYS[walkKind][next.childArray];
            if (next === undefined || nextKind === undefined)
                throw new POIError(`Unknown child array '${next?.childArray ?? ''}' on kind '${walkKind}'!`);
            walkKind = nextKind;
        }

        if (CHILD_ARRAYS[walkKind][query.childArray] === undefined)
            throw new POIError(`Unknown target child array '${query.childArray}'!`);

        const absentAncestor: ProvenAncestorAbsence = {
            stepIndex:  s,
            childArray: step.childArray,
            absentId:   step.id,
            proofForm:  ancRes.proofForm,
            arraySize:  ancRes.arraySize,
            ...(ancRes.lowerBound !== undefined ? { lowerBound: ancRes.lowerBound } : {}),
            ...(ancRes.upperBound !== undefined ? { upperBound: ancRes.upperBound } : {}),
        };

        return {
            roamingNetworkId: expectedRoamingNetworkId,
            trustSource,
            rootETag:         verifiedRootETag,
            commitId:         proof.commitId,
            revision:         proof.revision,
            path:             steps,
            childArray:       query.childArray,
            targetIds:        targets,
            absentAncestor,
            resolutions:      [],
        };
    }

    if (CHILD_ARRAYS[currentKind][query.childArray] === undefined)
        throw new POIError(`Unknown target child array '${query.childArray}' on kind '${currentKind}'!`);

    const targetForm  = get(currentEntity, query.childArray);
    const resolutions = targets.map(t => resolveTargetAbsenceInForm(targetForm, t, query.childArray));

    return {
        roamingNetworkId: expectedRoamingNetworkId,
        trustSource,
        rootETag:         verifiedRootETag,
        commitId:         proof.commitId,
        revision:         proof.revision,
        path:             steps,
        childArray:       query.childArray,
        targetIds:        targets,
        resolutions,
    };

}


/**
 * Verifies a general proof of absence against a `TrustAnchor` or `TrustContext` (SPECIFICATION.md sections 8.4 and 14.12).
 */
export function verifyAbsenceProof(basis:      TrustAnchor | TrustContext,
                                   proofValue: ChargingStationProof | JSONValue,
                                   query:      AbsenceProofQuery,
                                   options:    { at?: number | Date | string } = {}): VerifiedAbsenceProof {

    const proof        = proofValue instanceof ChargingStationProof ? proofValue : ChargingStationProof.parse(proofValue);
    const verification = basis instanceof TrustContext ? proof.verify(basis) : proof.verify(basis, options.at);
    const expectedRnId = basis instanceof TrustContext ? basis.roamingNetworkId : basis.id;

    return verifyAbsenceStructure(expectedRnId, 'attestation', verification.eTag, proof, query);

}

/**
 * Verifies a general proof of absence against an already trusted `effectiveTree` ETag, e.g. from a verified checkpoint or
 * commit inclusion proof (SPECIFICATION.md sections 8.4 and 14.12).
 */
export function verifyAbsenceProofAgainstETag(expectedRoamingNetworkId:  string,
                                              expectedEffectiveTreeETag: ETag,
                                              proofValue:                ChargingStationProof | JSONValue,
                                              query:                     AbsenceProofQuery): VerifiedAbsenceProof {

    if (expectedEffectiveTreeETag.format !== 'effectiveTree')
        throw new POIError('Expected ETag must be an effectiveTree ETag!');

    const proof = proofValue instanceof ChargingStationProof ? proofValue : ChargingStationProof.parse(proofValue);
    const calc  = proof.calculate();

    if (!sameETag(calc.eTag, expectedEffectiveTreeETag))
        throw new POIError(`Absence proof leads to '${etagToText(calc.eTag)}', not '${etagToText(expectedEffectiveTreeETag)}'!`);

    return verifyAbsenceStructure(expectedRoamingNetworkId, 'checkpoint-etag', calc.eTag, proof, query);

}
