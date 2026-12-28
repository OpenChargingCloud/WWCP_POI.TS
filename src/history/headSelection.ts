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

import { onlyProperties, requireObject, timeOf } from '../common.ts';
import { canonicalJSON } from '../json/canonical.ts';
import { get, isObject, without, type JSONValue } from '../json/value.ts';
import { sameETag, sameETags } from '../etags.ts';
import { KeyUsages } from '../keys.ts';
import { RoamingNetwork } from '../network/roamingNetwork.ts';
import { Attestation } from '../proofs/attestation.ts';
import { Commit, describeRoleSignature, SignatureRoles, type RoleSignature } from './commit.ts';
import { Checkpoint } from './checkpoint.ts';
import { ChangeSet, changeSetAsWritten, MERGE_CHANGE_SET_ID_PREFIX } from './changeSet.ts';
import { applyChangeSet, checkOwnership } from './apply.ts';
import { isCanonicalCommitOrder, tryMergeCommits } from './merge.ts';
import { FIRST_EPOCH, sameEpoch, type Epoch } from './epoch.ts';
import {
    checkCheckpointAlgorithms,
    checkCheckpointLink,
    checkCommitAlgorithms,
    checkEffectiveLastChanges,
    parseSnapshotEpoch,
    type EpochContext,
} from './snapshot.ts';
import type { Version } from './history.ts';
import { POIError, required } from '../errors.ts';

export { isCanonicalCommitOrder };

/** Summary of one tip in a branching history DAG (SPECIFICATION.md section 5.3). */
export interface HeadSelectionTip {
    readonly commitId: string;
    readonly revision: number;
    readonly quorumAnchoredRevision: number | null;
}

/** Result of quorum-anchored canonical head selection across all tips of a history DAG (SPECIFICATION.md section 5.3). */
export interface HeadSelectionResult {
    readonly headCommitId: string;
    readonly headRevision: number;
    readonly headQuorumAnchoredRevision: number | null;
    readonly tips: readonly HeadSelectionTip[];
}

/** Input to {@link selectCanonicalHead}. */
export interface HeadSelectionInput {
    /** Root snapshot `{ commit, roamingNetwork, epoch? }` or a {@link Version} `{ commit, network }`. */
    readonly root: JSONValue | Version;
    /** Commits descending from `root` in causal order (single-parent commits and pre-computed merge commits). */
    readonly commits?: readonly (JSONValue | Commit)[];
    /** Checkpoints held by the history, if any. */
    readonly checkpoints?: readonly (JSONValue | Checkpoint)[];
    /** Root attestations held by the history, if any. */
    readonly attestations?: readonly (JSONValue | Attestation)[];
    /** Point in time at which root attestations and signing-key validity windows are evaluated; `Date.now()` by default. */
    readonly at?: number | Date | string;
}

function checkSnapshotCommitCoverage(commit: Commit): void {
    for (const signature of commit.signatures) {
        commit.namedChangeSetSignatures(signature);
        if (commit.namesChangeSetSignatures && signature.changeSetSignatures?.length === 0)
            throw new POIError(
                `The signature of the commit '${commit.id}' by ${describeRoleSignature(signature)} covers signatures of its change set that do not suffice: no signature of the change set is named!`,
            );
    }
}

function isVersion(value: JSONValue | Version): value is Version {
    return (
        typeof value === 'object' &&
        value !== null &&
        'commit' in value &&
        'network' in value &&
        value.commit instanceof Commit &&
        value.network instanceof RoamingNetwork
    );
}

function parseRoot(root: JSONValue | Version): { readonly version: Version; readonly context: EpochContext } {
    if (isVersion(root)) {
        if (root.commit.roamingNetworkId !== root.network.id || !root.network.matchesCommitETags(root.commit.eTags))
            throw new POIError('The roaming network of the root does not lead to the ETags of its commit!');
        checkSnapshotCommitCoverage(root.commit);
        const epoch: Epoch =
            root.commit.profiles !== undefined ? { number: root.commit.epoch, profiles: root.commit.profiles } : FIRST_EPOCH;
        return { version: root, context: { epoch } };
    }

    const json = requireObject(root, 'The root snapshot');
    onlyProperties(
        json,
        [
            '@context',
            'timestamp',
            'commit',
            'roamingNetwork',
            'effectiveLastChanges',
            'runtimeStatus',
            'epoch',
            'checkpoint',
            'attestations',
            'keyStatements',
        ],
        'The root snapshot',
    );

    const network = RoamingNetwork.parse(get(json, 'roamingNetwork'));
    const commit = Commit.parse(get(json, 'commit'));

    checkEffectiveLastChanges(get(json, 'effectiveLastChanges'));

    const context: EpochContext =
        get(json, 'epoch') !== undefined
            ? parseSnapshotEpoch(get(json, 'epoch'))
            : { epoch: commit.profiles !== undefined ? { number: commit.epoch, profiles: commit.profiles } : FIRST_EPOCH };
    const { epoch, previous } = context;

    if (commit.roamingNetworkId !== network.id || !network.matchesCommitETags(commit.eTags))
        throw new POIError('The roaming network of the root snapshot does not lead to the ETags of its commit!');

    if (commit.epoch !== epoch.number || commit.identificationHash !== epoch.profiles.identificationHash)
        throw new POIError(`The root commit '${commit.id}' does not match epoch ${epoch.number}!`);

    if (commit.profiles !== undefined && !sameEpoch(epoch, { number: commit.epoch, profiles: commit.profiles }))
        throw new POIError(`The genesis '${commit.id}' does not match epoch ${epoch.number}!`);

    // The genesis of an epoch has the ETags of the final checkpoint before (11.3).
    if (commit.profiles !== undefined && previous !== undefined && !sameETags(commit.eTags, previous.eTags))
        throw new POIError(`The genesis '${commit.id}' of the snapshot is not one of its epoch ${epoch.number}!`);

    checkCommitAlgorithms(epoch, commit);
    checkSnapshotCommitCoverage(commit);

    return { version: { commit, network }, context };
}

/**
 * Selects the canonical head among all tips of a branching history DAG (SPECIFICATION.md sections 5.3 and 7):
 *
 * 1. Replays and verifies every commit in `commits` from `root` (single-parent commits with owner-signature checks and
 *    merge commits in canonical parent order).
 * 2. Computes each tip's `quorumAnchoredRevision` at `at`: the highest `revision` among the tip and its held ancestors
 *    that is vouched for by `minConsensus` distinct RNO holders via valid `roamingNetworkOperator` commit signatures,
 *    checkpoint signatures, or root attestations valid at `at` (`null` when none is).
 * 3. Orders tips by `(quorumAnchoredRevision descending, revision descending, commitId ascending)` so an unquorumed
 *    conflicting branch at higher `revision` cannot displace a quorum-backed head.
 */
export function selectCanonicalHead(input: HeadSelectionInput): HeadSelectionResult {
    if (!isObject(input as unknown as JSONValue) && typeof input !== 'object')
        throw new POIError('Head selection input must be an object!');

    const at = timeOf(input.at);
    const { version: root, context } = parseRoot(input.root);
    const { epoch } = context;
    const versions = new Map<string, Version>([[root.commit.id, root]]);
    const referencedAsParent = new Set<string>();

    const ancestorsOf = (commitId: string): Set<string> => {
        const visited = new Set<string>();
        const stack = [commitId];
        let currentId: string | undefined;
        while ((currentId = stack.pop()) !== undefined) {
            if (visited.has(currentId)) continue;
            const entry = versions.get(currentId);
            if (entry === undefined) continue;
            visited.add(currentId);
            if (currentId !== root.commit.id) for (const parentId of entry.commit.parentIds) stack.push(parentId);
        }
        return visited;
    };

    /** Refuses a commit signed with an algorithm its epoch does not accept (11.1). */
    const checkAlgorithmsOf = (commit: Commit): void => {
        for (const signature of commit.signatures)
            if (!epoch.profiles.allowsSignatureAlgorithm(signature.algorithm))
                throw new POIError(
                    `The signature algorithm '${signature.algorithm}' of a signature of the commit '${commit.id}' is not allowed in epoch ${epoch.number}!`,
                );
    };

    /** Refuses a commit with a signature naming signatures of its change set that do not suffice for it (5.4). */
    const checkCoverage = (commit: Commit, before: RoamingNetwork): void => {
        for (const signature of commit.signatures) {
            const covered = commit.namedChangeSetSignatures(signature);
            if (commit.coversEveryChangeSetSignature(signature) || !commit.namesChangeSetSignatures) continue;
            try {
                checkOwnership(before, ChangeSet.parse({ ...commit.changeSet, signatures: covered }));
            } catch (e) {
                throw new POIError(
                    `The signature of the commit '${commit.id}' by ${describeRoleSignature(signature)} covers signatures of its change set that do not suffice: ${e instanceof Error ? e.message : String(e)}`,
                );
            }
        }
    };

    for (const rawCommit of input.commits ?? []) {
        const commit = rawCommit instanceof Commit ? rawCommit : Commit.parse(rawCommit);

        // Held already: it only brings the signatures it has in addition (5.3), checked as those of a new one.
        const held = versions.get(commit.id);

        if (held !== undefined) {
            checkAlgorithmsOf(commit);
            const parentId = commit.id === root.commit.id ? undefined : commit.parentIds[0];
            const parent = parentId === undefined ? undefined : versions.get(parentId);
            if (parent === undefined) checkSnapshotCommitCoverage(commit);
            else if (!commit.isMerge) checkCoverage(commit, parent.network);
            versions.set(commit.id, { network: held.network, commit: held.commit.withSignatures(commit.signatures) });
            continue;
        }

        if (commit.roamingNetworkId !== root.network.id)
            throw new POIError(
                `The commit '${commit.id}' is for the roaming network '${commit.roamingNetworkId}', not for '${root.network.id}'!`,
            );

        if (commit.epoch !== epoch.number || commit.identificationHash !== epoch.profiles.identificationHash)
            throw new POIError(`The commit '${commit.id}' does not match epoch ${epoch.number}!`);

        checkAlgorithmsOf(commit);

        if (commit.parentIds.length === 0 || commit.parentIds.length > 2)
            throw new POIError(`The commit '${commit.id}' must have one parent, or two for a merge!`);

        for (const parentId of commit.parentIds)
            if (!versions.has(parentId)) throw new POIError(`The parent commit '${parentId}' of '${commit.id}' is unknown!`);

        const changeSet = ChangeSet.parse(commit.changeSet);

        for (const signature of changeSet.signatures)
            if (!epoch.profiles.allowsSignatureAlgorithm(signature.algorithm))
                throw new POIError(
                    `The signature algorithm '${signature.algorithm}' of the change set of '${commit.id}' is not allowed in epoch ${epoch.number}!`,
                );

        let network: RoamingNetwork;

        if (commit.parentIds.length === 1) {
            const parentId = required(commit.parentIds[0], 'parent commit identification');
            const parent = required(versions.get(parentId), `parent commit '${parentId}'`);

            if (commit.revision !== parent.commit.revision + 1)
                throw new POIError(
                    `The commit '${commit.id}' has revision ${commit.revision}, not ${parent.commit.revision + 1}!`,
                );

            network = applyChangeSet(parent.network, changeSet);

            checkCoverage(commit, parent.network);
        } else {
            const leftId = required(commit.parentIds[0], 'first parent commit identification');
            const rightId = required(commit.parentIds[1], 'second parent commit identification');
            const left = required(versions.get(leftId), `parent commit '${leftId}'`);
            const right = required(versions.get(rightId), `parent commit '${rightId}'`);

            if (left.commit.id === right.commit.id)
                throw new POIError(`The merge commit '${commit.id}' names '${left.commit.id}' twice!`);

            if (changeSet.signatures.length > 0)
                throw new POIError(
                    `The change set of the merge commit '${commit.id}' is signed, which the change set of a merge never is!`,
                );

            if (!isCanonicalCommitOrder(left.commit, right.commit))
                throw new POIError(`The parents of the merge commit '${commit.id}' are not in canonical commit order!`);

            if (ancestorsOf(left.commit.id).has(right.commit.id) || ancestorsOf(right.commit.id).has(left.commit.id))
                throw new POIError(`The merge commit '${commit.id}' merges an ancestor with its descendant!`);

            const expectedRevision = Math.max(left.commit.revision, right.commit.revision) + 1;
            if (commit.revision !== expectedRevision)
                throw new POIError(`The merge commit '${commit.id}' has revision ${commit.revision}, not ${expectedRevision}!`);

            if (!changeSet.id.startsWith(MERGE_CHANGE_SET_ID_PREFIX))
                throw new POIError(
                    `The change set '${changeSet.id}' of the merge commit '${commit.id}' is not a merge change set!`,
                );

            const commitsMap = new Map([...versions.entries()].map(([id, v]) => [id, v.commit]));
            const networksMap = new Map([...versions.entries()].map(([id, v]) => [id, v.network]));
            const merged = tryMergeCommits(commitsMap, networksMap, left.commit, right.commit);

            if (merged.status === 'conflict')
                throw new POIError(
                    `The merge commit '${commit.id}' merges conflicting commits: ${merged.conflicts.map(c => c.description).join(' ')}`,
                );

            const expectedCS = canonicalJSON(without(changeSetAsWritten(merged.changeSet.json), '@context', 'signatures'));
            const actualCS = canonicalJSON(without(changeSetAsWritten(changeSet.json), '@context', 'signatures'));

            if (expectedCS !== actualCS) throw new POIError(`The merge commit '${commit.id}' is not the merge of its parents!`);

            network = merged.network;
        }

        if (!network.matchesCommitETags(commit.eTags))
            throw new POIError(`The commit '${commit.id}' does not lead to its ETags!`);

        versions.set(commit.id, { commit, network });
        for (const parentId of commit.parentIds) referencedAsParent.add(parentId);
    }

    // Parse and validate checkpoints against held commits.
    const checkpoints: Checkpoint[] = [];

    for (const rawCheckpoint of input.checkpoints ?? []) {
        const checkpoint = rawCheckpoint instanceof Checkpoint ? rawCheckpoint : Checkpoint.parse(rawCheckpoint);

        if (checkpoint.roamingNetworkId !== root.network.id)
            throw new POIError(
                `The checkpoint '${checkpoint.id}' is for '${checkpoint.roamingNetworkId}', not '${root.network.id}'!`,
            );

        if (checkpoint.epoch !== epoch.number || checkpoint.identificationHash !== epoch.profiles.identificationHash)
            throw new POIError(`The checkpoint '${checkpoint.id}' does not match epoch ${epoch.number}!`);

        checkCheckpointLink(context, checkpoint);
        checkCheckpointAlgorithms(context, checkpoint);

        // Held already: it only brings the signatures it has in addition (10.2).
        const heldAt = checkpoints.findIndex(held => held.id === checkpoint.id);
        const held = checkpoints[heldAt];

        if (held !== undefined) {
            checkpoints[heldAt] = held.withSignatures(checkpoint.signatures);
            continue;
        }

        const target = versions.get(checkpoint.commitId);

        if (target === undefined)
            throw new POIError(
                `The commit '${checkpoint.commitId}' of the checkpoint is unknown here, or not of its revision and ETags!`,
            );

        if (!checkpoint.isOf(target.commit))
            throw new POIError(
                `The checkpoint '${checkpoint.id}' does not match the revision or ETags of its commit '${checkpoint.commitId}'!`,
            );

        const latest = checkpoints.at(-1);

        if (latest !== undefined && (checkpoint.sequence !== latest.sequence + 1 || checkpoint.previousId !== latest.id))
            throw new POIError(`The checkpoint '${checkpoint.id}' does not follow the previous checkpoint '${latest.id}'!`);

        if (checkpoint.isFinal && latest?.commitId === checkpoint.commitId) checkpoint.verifyCommits([target.commit]);
        else {
            const included = ancestorsOf(checkpoint.commitId);

            if (latest !== undefined && !included.has(latest.commitId))
                throw new POIError(
                    `The commit of the checkpoint '${checkpoint.id}' does not follow the commit of the previous checkpoint!`,
                );

            // The first one of a root that is no genesis is taken without its commits, which are not held here (10.1).
            if (latest !== undefined || root.commit.parentIds.length === 0) {
                if (latest !== undefined) for (const id of ancestorsOf(latest.commitId)) included.delete(id);
                checkpoint.verifyCommits([...included].map(id => required(versions.get(id), `commit '${id}'`).commit));
            }
        }

        checkpoints.push(checkpoint);
    }

    // Parse attestations.
    const attestations = (input.attestations ?? []).map(raw => (raw instanceof Attestation ? raw : Attestation.parse(raw)));

    const isQuorumBacked = (version: Version): boolean => {
        const op = version.network.operator;
        if (op === undefined) return false;

        const keys = op.signingKeys;
        if (keys.length === 0) return false;

        const holders = new Set<string>();
        const commit = version.commit;

        const signatureCoversChangeSet = (commit: Commit, signature: RoleSignature): boolean => {
            let covered: ReturnType<Commit['namedChangeSetSignatures']>;
            try {
                covered = commit.namedChangeSetSignatures(signature);
            } catch {
                return false;
            }
            if (commit.coversEveryChangeSetSignature(signature) || !commit.namesChangeSetSignatures) return true;
            const parentId = commit.parentIds[0];
            const parent = parentId !== undefined && commit.id !== root.commit.id ? versions.get(parentId) : undefined;
            if (parent === undefined) return false;
            try {
                checkOwnership(parent.network, ChangeSet.parse({ ...commit.changeSet, signatures: covered }));
                return true;
            } catch {
                return false;
            }
        };

        // 1. Valid RNO commit signatures on `commit`.
        for (const signature of commit.signatures) {
            if (signature.role !== SignatureRoles.RoamingNetworkOperator) continue;

            if (!epoch.profiles.allowsSignatureAlgorithm(signature.algorithm)) continue;

            if (!signatureCoversChangeSet(commit, signature)) continue;

            const key = keys.find(candidate => candidate.id === signature.keyId);
            if (key === undefined || !key.maySign(KeyUsages.Party) || !key.isValidAt(signature.signedAt)) continue;

            try {
                commit.verifySignature(signature, key);
            } catch {
                continue;
            }

            holders.add(key.holderOrUnnamed);
            if (holders.size >= op.minConsensus) return true;
        }

        // 2. Valid RNO signatures on any held checkpoint of `commit`.
        for (const checkpoint of checkpoints) {
            if (checkpoint.commitId !== commit.id) continue;

            for (const signature of checkpoint.signatures) {
                if (signature.role !== SignatureRoles.RoamingNetworkOperator) continue;

                const key = keys.find(candidate => candidate.id === signature.keyId);
                if (key === undefined || !key.maySign(KeyUsages.Party) || !key.isValidAt(signature.signedAt)) continue;

                try {
                    checkpoint.verifySignature(signature, key);
                } catch {
                    continue;
                }

                holders.add(key.holderOrUnnamed);
                if (holders.size >= op.minConsensus) return true;
            }
        }

        // 3. Valid RNO root attestations of `commit` valid at `at`.
        for (const attestation of attestations) {
            if (
                attestation.roamingNetworkId !== commit.roamingNetworkId ||
                attestation.commitId !== commit.id ||
                attestation.revision !== commit.revision ||
                attestation.subject !== undefined ||
                attestation.role !== SignatureRoles.RoamingNetworkOperator ||
                !epoch.profiles.allowsSignatureAlgorithm(attestation.algorithm) ||
                !attestation.isValidAt(at) ||
                !commit.eTags.some(eTag => eTag.format === 'effectiveTree' && sameETag(eTag, attestation.eTag))
            )
                continue;

            const key = keys.find(candidate => candidate.id === attestation.keyId);
            if (key === undefined || !key.maySign(KeyUsages.Party) || !key.isValidAt(attestation.signedAt) || !key.isValidAt(at))
                continue;

            try {
                attestation.verifySignature(key);
            } catch {
                continue;
            }

            holders.add(key.holderOrUnnamed);
            if (holders.size >= op.minConsensus) return true;
        }

        return false;
    };

    const quorumBackedCache = new Map<string, boolean>();
    const isCommitQuorumBacked = (commitId: string): boolean => {
        const cached = quorumBackedCache.get(commitId);
        if (cached !== undefined) return cached;
        const backed = isQuorumBacked(required(versions.get(commitId), `commit '${commitId}'`));
        quorumBackedCache.set(commitId, backed);
        return backed;
    };

    const quorumAnchoredRevisionOf = (tipId: string): number | null => {
        const orderedAncestors = [...ancestorsOf(tipId)]
            .map(id => required(versions.get(id), `commit '${id}'`).commit)
            .sort((a, b) => (isCanonicalCommitOrder(a, b) ? -1 : 1));

        for (const ancestor of orderedAncestors) if (isCommitQuorumBacked(ancestor.id)) return ancestor.revision;

        return null;
    };

    const tipCommits = [...versions.values()].map(v => v.commit).filter(c => !referencedAsParent.has(c.id));

    const tips: HeadSelectionTip[] = tipCommits
        .map(commit => ({
            commitId: commit.id,
            revision: commit.revision,
            quorumAnchoredRevision: quorumAnchoredRevisionOf(commit.id),
        }))
        .sort((left, right) => {
            const leftRank = left.quorumAnchoredRevision ?? -1;
            const rightRank = right.quorumAnchoredRevision ?? -1;
            if (leftRank !== rightRank) return rightRank - leftRank;

            const leftCommit = required(versions.get(left.commitId), `commit '${left.commitId}'`).commit;
            const rightCommit = required(versions.get(right.commitId), `commit '${right.commitId}'`).commit;
            return leftCommit.id === rightCommit.id ? 0 : isCanonicalCommitOrder(leftCommit, rightCommit) ? -1 : 1;
        });

    const head = required(tips[0], 'head tip');

    return {
        headCommitId: head.commitId,
        headRevision: head.revision,
        headQuorumAnchoredRevision: head.quorumAnchoredRevision,
        tips,
    };
}
