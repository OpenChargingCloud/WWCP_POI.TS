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

import { CONTEXT_PREFIX } from '../common.ts';
import { get, isArray, isObject, type JSONObject, type JSONValue } from '../json/value.ts';
import { timestampOf } from '../network/poiJSON.ts';
import { compactJSON } from '../qidigital/json.ts';
import { sameETags } from '../etags.ts';
import { ChangeSet } from './changeSet.ts';
import type { Commit, RoleSignature } from './commit.ts';
import type { Checkpoint } from './checkpoint.ts';
import { EpochProfiles, FIRST_EPOCH, parseEpoch, parseEpochLink, type Epoch, type EpochLink } from './epoch.ts';
import { POIError } from '../errors.ts';

// What a history started from a snapshot (10.5, 11.3) and the head selection (5.3) read and refuse alike: the epoch of a
// snapshot with the one before, its effective last changes, and the signature algorithms of commits and checkpoints.

/** The context of an effective last change, where it is given. */
const EFFECTIVE_LAST_CHANGE_CONTEXT = CONTEXT_PREFIX + 'roamingNetwork/effectiveLastChange/v1';

/** An epoch with what is known of the one before: its final checkpoint, and its profiles (11.3). */
export interface EpochContext {
    readonly epoch: Epoch;
    readonly previous?: EpochLink | undefined;
    readonly previousProfiles?: EpochProfiles | undefined;
}

/**
 * Refuses the `effectiveLastChanges` of a snapshot WWCP_POI3 does not read (`TryTakeEffectiveFloors`, POIEffectiveLastChange):
 * an array of `{entityType, entityId, lastChange}`, absent or `null` when there are none. They are the floors of the
 * `lastChange` of effective members POI_API keeps at runtime (8.8, point 3): the effective tree takes the `lastChange` of an
 * effective member without them (8.1), so they are read, not taken.
 */
export function checkEffectiveLastChanges(value: JSONValue | undefined): void {
    if (value === undefined || value === null) return;

    if (!isArray(value)) throw new POIError('The effective last changes of a snapshot must be a JSON array!');

    for (const item of value) {
        const valid =
            isObject(item) &&
            (get(item, '@context') === undefined || get(item, '@context') === EFFECTIVE_LAST_CHANGE_CONTEXT) &&
            typeof get(item, 'entityType') === 'string' &&
            typeof get(item, 'entityId') === 'string' &&
            typeof get(item, 'lastChange') === 'string' &&
            timestampOf(get(item, 'lastChange') as string) !== undefined;

        if (!valid) throw new POIError(`Invalid effective last change '${compactJSON(item)}' of a snapshot!`);
    }
}

/**
 * Reads the epoch of a snapshot of a history after the first one, `{ epoch, profiles, previous?, previousProfiles? }`, as
 * WWCP_POI3 reads it (`TryFromSnapshot`): the epoch before is the one just before, and its profiles are given from the third
 * epoch on only, those of the first one being the default ones.
 */
export function parseSnapshotEpoch(value: JSONValue | undefined): EpochContext {
    let context: EpochContext;

    try {
        const epoch = parseEpoch(value);
        const json = value as JSONObject;
        const previous = get(json, 'previous');
        const previousProfiles = get(json, 'previousProfiles');

        context = {
            epoch,
            previous: previous === undefined ? undefined : parseEpochLink(previous),
            previousProfiles: previousProfiles === undefined ? undefined : EpochProfiles.parse(previousProfiles),
        };
    } catch (e) {
        throw new POIError(`Invalid epoch of the snapshot: ${e instanceof Error ? e.message : String(e)}`);
    }

    const { epoch, previous, previousProfiles } = context;

    if (previous !== undefined && previous.epoch !== epoch.number - 1)
        throw new POIError(`The epoch before the epoch ${epoch.number} is not the epoch ${previous.epoch}!`);

    if (previousProfiles !== undefined && epoch.number <= 2)
        throw new POIError(
            epoch.number === 1
                ? 'The first epoch has no epoch before, nor its profiles!'
                : 'The epoch before the epoch 2 is the first one, of the default profiles: they are not given!',
        );

    return context;
}

/** The epoch a genesis names with its profiles (11.3), or the first one: a later commit names the number of its epoch only. */
export function epochOfGenesis(commit: Commit): Epoch {
    return commit.profiles !== undefined ? { number: commit.epoch, profiles: commit.profiles } : FIRST_EPOCH;
}

/** The epoch a snapshot names, or the one of its genesis where it names none, as WWCP_POI3 takes it. */
export function epochOfSnapshot(epoch: JSONValue | undefined, commit: Commit): EpochContext {
    return epoch === undefined ? { epoch: epochOfGenesis(commit) } : parseSnapshotEpoch(epoch);
}

/**
 * The profiles of the epoch before, if they are known: the first checkpoint of an epoch is signed with the algorithms of
 * both (11.3). Those of the first epoch are the default ones.
 */
export const profilesOfTheEpochBefore = (context: EpochContext): EpochProfiles | undefined =>
    context.epoch.number === 1 ? undefined : context.epoch.number === 2 ? EpochProfiles.FIRST : context.previousProfiles;

/** Refuses a signature algorithm the epoch does not accept (`SignatureAlgorithmError`); `what` names whose it is. */
export function checkEpochAlgorithm(epoch: Epoch, algorithm: string, what: string): void {
    if (!epoch.profiles.allowsSignatureAlgorithm(algorithm))
        throw new POIError(
            `The signature algorithm '${algorithm}' of ${what} is not one of the epoch ${epoch.number}` +
                (epoch.profiles.signatureAlgorithms.length > 0 ? `, ${epoch.profiles.signatureAlgorithms.join(', ')}!` : '!'),
        );
}

/** Refuses a commit signed, or whose change set is signed, with an algorithm the epoch does not accept (`CommitSignatureAlgorithmError`). */
export function checkCommitAlgorithms(epoch: Epoch, commit: Commit): void {
    for (const signature of commit.signatures)
        checkEpochAlgorithm(epoch, signature.algorithm, `a signature of the commit '${commit.id}'`);

    if (commit.changeSet !== undefined)
        for (const signature of ChangeSet.parse(commit.changeSet).signatures)
            checkEpochAlgorithm(epoch, signature.algorithm, `a signature of the change set of the commit '${commit.id}'`);
}

/**
 * Refuses the first checkpoint of an epoch naming another final checkpoint of the one before than the one the epoch
 * started from (11.3), where it is known.
 */
export function checkCheckpointLink(context: EpochContext, checkpoint: Checkpoint): void {
    const given = checkpoint.previous;
    const known = context.previous;

    // The same final checkpoint with other ETags is told as such, not by naming one id twice, as WWCP_POI3 tells it.
    if (
        given !== undefined &&
        known !== undefined &&
        (given.epoch !== known.epoch || given.checkpointId !== known.checkpointId || !sameETags(given.eTags, known.eTags))
    )
        throw new POIError(
            given.checkpointId === known.checkpointId
                ? `The checkpoint names the final checkpoint '${given.checkpointId}' of the epoch before with other ETags than this epoch starts from!`
                : `The checkpoint names the final checkpoint '${given.checkpointId}' of the epoch before, but this epoch starts from '${known.checkpointId}'!`,
        );
}

/**
 * Refuses a checkpoint with a signature in an algorithm its epoch does not accept: the first one of an epoch is signed
 * with the algorithms of both epochs, every later one only with those of its own. Without the profiles of the epoch
 * before, only those of its own are taken (`CheckpointSignatureAlgorithmError`).
 */
export function checkCheckpointAlgorithms(
    context: EpochContext,
    checkpoint: Checkpoint,
    signatures: readonly RoleSignature[] = checkpoint.signatures,
): void {
    const { epoch } = context;

    for (const { algorithm } of signatures) {
        const what = `a signature of the checkpoint '${checkpoint.id}'`;

        if (checkpoint.previous === undefined || epoch.profiles.allowsSignatureAlgorithm(algorithm)) {
            checkEpochAlgorithm(epoch, algorithm, what);
            continue;
        }

        const before = profilesOfTheEpochBefore(context);

        if (before === undefined)
            throw new POIError(
                `The signature algorithm '${algorithm}' of ${what} is not one of the epoch ${epoch.number}, ${epoch.profiles.signatureAlgorithms.join(', ')}, and the profiles of the epoch ${epoch.number - 1} are not known here!`,
            );

        if (!before.allowsSignatureAlgorithm(algorithm))
            throw new POIError(
                `The signature algorithm '${algorithm}' of ${what} is neither one of the epoch ${epoch.number}, ${epoch.profiles.signatureAlgorithms.join(', ')}, nor of the epoch ${epoch.number - 1}, ${before.signatureAlgorithms.join(', ')}!`,
            );
    }
}
