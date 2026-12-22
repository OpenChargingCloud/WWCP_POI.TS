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

import { toTimestamp } from '../common.ts';
import { POIError } from '../errors.ts';
import { type ETag, jsonETag, cborETag, sameETag, etagToText } from '../etags.ts';
import { get, clone } from '../json/value.ts';
import { ignoringCase } from '../network/identifications.ts';
import { timestampOf } from '../network/poiJSON.ts';
import { RoamingNetwork } from '../network/roamingNetwork.ts';
import type { ChangeSet } from './changeSet.ts';
import { applyOne } from './changes/dispatch.ts';
import { checkOperatorChanges, checkStatedBy, changedReleaseVersion, checkKeyHolders } from './changes/finalize.ts';
import { checkOwnership } from './changes/ownership.ts';
import { brokenPrecondition } from './preconditions.ts';

export { changeablePropertiesOf, applyMergeChanges } from './changes/merge.ts';
export { type PartyKeys, partiesOf } from './changes/owners.ts';
export { checkOwnership } from './changes/ownership.ts';

// Applying a change set to a version (SPECIFICATION.md sections 4 and 4.1), as RoamingNetwork.ChangeSets.cs,
// RoamingNetwork.InfrastructureChanges.cs and RoamingNetwork.Ownership.cs of the C# implementation do, on the JSON of the
// content: the owners of every change signed it, the change set fits the version, its changes apply, and the result has its
// after ETags. Whatever this library calculates otherwise than the C# implementation ends in other after ETags, and the
// change set is refused: it never takes a version the change set does not lead to.

/** Checks given ETags against those of a version: each the one of its format and algorithm (`MatchETags`). */
function matchETags(given: readonly ETag[], version: RoamingNetwork, what: string): void {
    for (const eTag of given) {
        const expected =
            eTag.format === 'json'
                ? jsonETag(version.content, eTag.algorithm)
                : eTag.format === 'cbor'
                  ? cborETag(version.content, eTag.algorithm)
                  : version.effectiveTreeETag(eTag.algorithm);

        if (!sameETag(eTag, expected))
            throw new POIError(
                `${what}: the ${eTag.format} ETag (${eTag.algorithm}) is ${etagToText(expected)}, not ${etagToText(eTag)}!`,
            );
    }

    if (!given.some(eTag => eTag.format === 'json') || !given.some(eTag => eTag.format === 'cbor'))
        throw new POIError(`${what}: a change set names the json and the cbor ETags!`);
}

/**
 * The stamp of a change set applied to the given version (SPECIFICATION.md 4, S5): its createdAt, or the lastChange of the
 * roaming network of the version, where that is later; in milliseconds since 1970.
 */
export function stampOf(before: RoamingNetwork, changeSet: ChangeSet): number {
    const lastChange = get(before.content, 'lastChange');
    const last = typeof lastChange === 'string' ? timestampOf(lastChange) : undefined;
    return last !== undefined && last > changeSet.createdAt ? last : changeSet.createdAt;
}

/**
 * Applies a change set to the version it fits (4, 5.2): its owners signed it (unless `checkOwnership` is false), its
 * `beforeETags` are those of the version, its changes apply, and the result has its `afterETags`. Returns the new version.
 */
export function applyChangeSet(
    before: RoamingNetwork,
    changeSet: ChangeSet,
    options: { checkOwnership?: boolean } = {},
): RoamingNetwork {
    // Its roaming network compared without case, as RoamingNetwork_Id compares it.
    if (ignoringCase(changeSet.roamingNetworkId) !== ignoringCase(before.id))
        throw new POIError(`The change set is for the roaming network '${changeSet.roamingNetworkId}', not for '${before.id}'!`);

    if (options.checkOwnership ?? true) checkOwnership(before, changeSet);

    matchETags(changeSet.beforeETags, before, 'The change set does not fit this version of the roaming network');

    // Its preconditions hold in the version it is applied to (4): the entities they name have the ETags they name.
    const broken = brokenPrecondition(before.content, changeSet.preconditions);

    if (broken !== undefined) throw new POIError(`The change set does not fit this version of the roaming network: ${broken}`);

    const content = clone(before.content);

    // What the change set is stamped with, as lastChange and as the created of what it adds: its createdAt, or the
    // lastChange of the version it is applied to, where it was created before it. So no lastChange goes back, whatever time
    // its signer chose (SPECIFICATION.md 4, POI3-ISSUES.md S5, WWCP_POI 12e993a); its keys are checked at its createdAt still.
    const createdAt = toTimestamp(stampOf(before, changeSet));

    changeSet.changes.forEach((change, index) => {
        applyOne(before, content, change, index, createdAt);
    });

    checkOperatorChanges(content);

    checkStatedBy(before, content, changeSet);

    const changedVersion = changedReleaseVersion(before.content, content);

    if (changedVersion !== undefined) throw new POIError(changedVersion);

    // A change set sets the lastChange of the roaming network always, to its stamp (4).
    content['lastChange'] = createdAt;

    const after = RoamingNetwork.afterChangeSet(content, before.content);

    matchETags(changeSet.afterETags, after, 'The result does not match the change set');

    checkKeyHolders(before, after);

    return after;
}
