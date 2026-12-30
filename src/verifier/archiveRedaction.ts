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

import { currentBudget } from '../verificationBudget.ts';
import { traced, type VerificationTrace } from '../verificationTrace.ts';
import {
    onlyProperties,
    optionalString,
    requireArray,
    requireInteger,
    requireObject,
    requireString,
    requireTimestamp,
    timeOf,
    toTimestamp,
} from '../common.ts';
import { canonicalJSONBytes, ordinal } from '../json/canonical.ts';
import { clone, get, isArray, isObject, set, without, type JSONObject, type JSONValue } from '../json/value.ts';
import { bytesEqual, isLowerHex, toHex } from '../encoding/text.ts';
import { hashAlgorithmOfIdentification, isHashAlgorithm, type HashAlgorithm } from '../crypto/hash.ts';
import { etagToJSON, parseETags, sameETag, sameETags, type ETag } from '../etags.ts';
import { auditPath, leafHash, merkleRootOfLeafHashes } from '../merkle.ts';
import { ARCHIVE_SEGMENT_CONTEXT, parseArchiveSegmentInfo } from '../history/archive.ts';
import { COMMIT_CONTEXT, Commit } from '../history/commit.ts';
import { Checkpoint } from '../history/checkpoint.ts';
import { RoamingNetwork } from '../network/roamingNetwork.ts';
import { CHILD_ARRAYS, prunedDigest, prunedTree, type TreeNodeKind } from '../network/tree.ts';
import { PriceStatement, priceStatementsRoot } from '../proofs/priceStatement.ts';
import { StatusStatement, statusStatementsRoot } from '../proofs/statusStatement.ts';
import type { TrustContext } from '../proofs/trustContext.ts';
import { verifyCheckpointLine } from './checkpoints.ts';
import { ArchivePlaces, isAtOrBelow } from './archivePlaces.ts';
import { HistoricalTrustContext, verifyAuthorizedCheckpoint, type HistoricalMeterPolicy } from './historicalMeasurements.ts';
import { POIError } from '../errors.ts';

/** One entity targeted for GDPR Art. 17 erasure inside an `archiveSegment/v1` (SPECIFICATION.md 10.6, 10.7 p. 1). */
export interface ArchiveRedactionTarget {
    readonly entityType: string;
    readonly entityId: string;
}

/** Counts batches, including multiple entries naming the same checkpoint. Authority refers to the
 * checkpoint signers. Statement signatures and tariff applicability are separate checks. */
export interface ArchiveVerificationCoverage {
    readonly supplied: number;
    readonly parsed: number;
    readonly integrityVerified: number;
    readonly authorityVerified: number;
    readonly missingCheckpointIds: readonly string[];
}

export interface ArchiveCheckpointEvidence {
    readonly checkpoint: Checkpoint | JSONValue;
    readonly operator: JSONValue;
}

export interface TrustedArchiveSegment extends VerifiedArchiveSegment {
    /**
     * Every checkpoint given, by the holders and witnesses its signatures were counted for. A checkpoint whose head is
     * the base of a later segment stands here but not among `verifiedCheckpointIds`: its signed head authenticates the
     * base, but the commits Merkle tree of the commits before it is not rebuilt.
     */
    readonly authorities: readonly {
        readonly checkpointId: string;
        readonly signedBy: readonly string[];
        readonly witnessedBy: readonly string[];
    }[];
}

/** Verification summary of an unredacted or GDPR-redacted `archiveSegment/v1`. */
export interface VerifiedArchiveSegment {
    readonly priceCoverage: ArchiveVerificationCoverage;
    readonly statusCoverage: ArchiveVerificationCoverage;
    /** Commit IDs without coverage, including the base if applicable. */
    readonly uncoveredCommitIds: readonly string[];
    readonly segmentNumber: number;
    readonly rootCommitId: string;
    readonly endCommitId: string;
    readonly fromRevision: number;
    readonly toRevision: number;
    readonly baseRedacted: boolean;
    readonly redactedCommitIds: readonly string[];
    /** The checkpoints given whose commits Merkle tree the segment's commits match. */
    readonly verifiedCheckpointIds: readonly string[];
    /**
     * The batches of archived price statements, as WWCP_POI3 counts them: also those of a checkpoint not given, whose
     * root nothing checked.
     */
    readonly archivedPriceCheckpointCount: number;
    /** The batches of archived status statements, counted as those of price statements. */
    readonly archivedStatusCheckpointCount: number;
}

const ARRAY_ENTITY_TYPES: Readonly<Record<string, readonly string[]>> = {
    chargingStationOperators: ['ChargingStationOperator'],
    chargingPools: ['ChargingPool'],
    chargingStations: ['ChargingStation'],
    EVSEs: ['EVSE'],
    chargingTariffs: ['ChargingTariff'],
    EVSETemplates: ['EVSETemplate'],
    chargingStationTemplates: ['ChargingStationTemplate'],
    chargingPoolTemplates: ['ChargingPoolTemplate'],
    chargingTariffTemplates: ['ChargingTariffTemplate'],
    energyMeterTemplates: ['EnergyMeterTemplate'],
    EVSEGroups: ['EVSEGroup'],
    chargingStationGroups: ['ChargingStationGroup'],
    chargingPoolGroups: ['ChargingPoolGroup'],
    chargingTariffGroups: ['ChargingTariffGroup'],
    energyMeterGroups: ['EnergyMeterGroup'],
    chargingTariffOffers: ['ChargingTariffOffer'],
    parkingSpaces: ['ParkingSpace'],
    eMobilityProviders: ['EMobilityProvider'],
    gridOperators: ['GridOperator'],
    gridConnectionPoints: ['GridConnectionPoint'],
    parkingOperators: ['ParkingOperator'],
    parkingGarages: ['ParkingGarage'],
    parkingSensors: ['ParkingSensor'],
    parkingSpaceTemplates: ['ParkingSpaceTemplate'],
    parkingSpaceGroups: ['ParkingSpaceGroup'],
    parkingProducts: ['ParkingProduct'],
    chargingStationManufacturers: ['ChargingStationManufacturer'],
    chargingStationModels: ['ChargingStationModel'],
    energyMeterManufacturers: ['EnergyMeterManufacturer'],
    energyMeterModels: ['EnergyMeterModel'],
    transparencySoftwareManufacturers: ['TransparencySoftwareManufacturer'],
    transparencySoftware: ['TransparencySoftware'],
    conformityAssessmentBodies: ['ConformityAssessmentBody'],
    certificates: ['ConformityCertificate', 'Certificate'],
    calibrationLaboratories: ['CalibrationLaboratory'],
};

function matchesTargetInArray(childArrayName: string, childId: string, targetKeys: ReadonlySet<string>): boolean {
    const types = ARRAY_ENTITY_TYPES[childArrayName];
    if (types !== undefined) {
        for (const t of types) if (targetKeys.has(`${t}\u0000${childId}`)) return true;
    }
    for (const entry of targetKeys) {
        if (entry.endsWith(`\u0000${childId}`)) return true;
    }
    return false;
}

function containsEntityId(value: JSONValue | undefined, targetId: string): boolean {
    if (value === undefined || value === null) return false;
    if (isObject(value)) {
        if (get(value, '@id') === targetId) return true;
        for (const v of Object.values(value)) if (containsEntityId(v, targetId)) return true;
        return false;
    }
    if (isArray(value)) return value.some(item => containsEntityId(item, targetId));
    return false;
}

/**
 * An entity of the base without the targets below it, each child array in any form of a pruned one (8.4): what is erased
 * of a complete array turns it into a partial one, what is erased of a partial one leaves out its leaf, and an array with
 * nothing left is its root and size. The digest of the entity stays, as every audit path does.
 */
function pruneTargetsFromNode(
    entity: JSONObject,
    kind: TreeNodeKind,
    algorithm: HashAlgorithm,
    targetKeys: ReadonlySet<string>,
): { pruned: JSONObject; removedAny: boolean } {
    let removedAny = false;
    const result = clone(entity);

    for (const [arrName, childKind] of Object.entries(CHILD_ARRAYS[kind])) {
        const form = get(entity, arrName);
        const leaves = isObject(form) ? get(form, '@leaves') : undefined;
        const children = isArray(form)
            ? form.filter(isObject)
            : isArray(leaves)
              ? leaves.map(leaf => requireObject(get(requireObject(leaf, 'A leaf'), '@entity'), 'The entity of a leaf'))
              : [];

        const kept = children.map(child => {
            const id = get(child, '@id');
            return typeof id === 'string' && matchesTargetInArray(arrName, id, targetKeys)
                ? undefined
                : pruneTargetsFromNode(child, childKind, algorithm, targetKeys);
        });

        // Nothing to erase in it, or given by its root only.
        if (kept.every(child => child !== undefined && !child.removedAny)) continue;

        removedAny = true;

        if (kept.every(child => child === undefined)) {
            const head = get(prunedDigest(entity, kind, algorithm).skeleton, arrName);
            set(result, arrName, requireObject(head, 'The root and size of a child array'));
        } else if (isObject(form)) {
            // The audit paths of what stays hold the hash of what is erased.
            set(result, arrName, {
                ...form,
                '@leaves': (leaves as readonly JSONObject[]).flatMap((leaf, index) => {
                    const child = kept[index];
                    return child === undefined ? [] : [{ ...leaf, '@entity': child.pruned }];
                }),
            });
        } else {
            const leafHashes = children.map(child => prunedDigest(child, childKind, algorithm).digest);
            set(result, arrName, {
                '@size': leafHashes.length,
                '@leaves': kept.flatMap((child, index) =>
                    child === undefined
                        ? []
                        : [
                              {
                                  '@index': index,
                                  '@auditPath': auditPath(algorithm, leafHashes, index).map(hash => toHex(hash)),
                                  '@entity': child.pruned,
                              },
                          ],
                ),
            });
        }
    }

    return { pruned: result, removedAny };
}

/** The hash algorithm of a redacted base: left out, the one of the first effective tree of its commit (10.6); null is not left out. */
function algorithmOfPrunedBase(base: JSONObject, commit: Commit): HashAlgorithm {
    const given = get(base, 'hashAlgorithm');
    const algorithm = given === undefined ? commit.eTags.find(e => e.format === 'effectiveTree')?.algorithm : given;
    if (!isHashAlgorithm(algorithm))
        throw new POIError("Redacted archive segment base requires a valid 'hashAlgorithm'!", { code: 'ARCHIVE_INVALID' });
    return algorithm;
}

/**
 * Redacts all occurrences of `targets` from an `archiveSegment/v1` JSON document while preserving `base.commit.eTags`
 * (via `base.prunedRoamingNetwork`) and `{ @id, revision, eTags, parentIds }` on redacted commits so checkpoint Merkle
 * verification under SPECIFICATION.md sections 10.4 and 10.6 continues to hold. A base redacted already is redacted further.
 *
 * Erasing an entity erases all below it, in the commits as in the base: a commit is redacted where it touches an entity
 * that is a target or below one, at any depth, before the commit or after it, and names the target. Where the segment no
 * longer says what embeds an entity, e.g. as its base is redacted already, it is taken as below every target that can
 * embed it.
 */
export function redactArchiveSegment(
    segmentValue: JSONValue,
    targets: readonly ArchiveRedactionTarget[],
    erasedAt: number | Date | string,
    reason?: string,
): JSONObject {
    const segment = clone(requireObject(segmentValue, 'An archive segment'));
    if (targets.length === 0) throw new POIError('Archive redaction requires at least one target!', { code: 'ARCHIVE_INVALID' });

    const targetKeys = new Set<string>();
    for (const t of targets) {
        if (
            typeof t.entityType !== 'string' ||
            t.entityType.trim() === '' ||
            t.entityType.trim() !== t.entityType ||
            typeof t.entityId !== 'string' ||
            t.entityId.trim() === '' ||
            t.entityId.trim() !== t.entityId
        )
            throw new POIError('Invalid archive redaction target!', { code: 'ARCHIVE_INVALID' });
        targetKeys.add(`${t.entityType}\u0000${t.entityId}`);
    }

    const baseObj = requireObject(get(segment, 'base'), 'The base of an archive segment');
    const rootCommit = Commit.parse(get(baseObj, 'commit'));

    if (isObject(get(baseObj, 'roamingNetwork'))) {
        const parsedRn = RoamingNetwork.parse(get(baseObj, 'roamingNetwork'));
        const effTreeTag = rootCommit.eTags.find(e => e.format === 'effectiveTree');
        if (effTreeTag === undefined) throw new POIError('Base commit has no effectiveTree ETag!', { code: 'ARCHIVE_INVALID' });

        const { pruned, removedAny } = pruneTargetsFromNode(
            parsedRn.effectiveContent,
            'roamingNetwork',
            effTreeTag.algorithm,
            targetKeys,
        );
        if (removedAny) {
            const newBase = without(baseObj, 'roamingNetwork');
            set(newBase, 'hashAlgorithm', effTreeTag.algorithm);
            set(newBase, 'prunedRoamingNetwork', pruned);
            set(segment, 'base', newBase);
        }
    } else if (isObject(get(baseObj, 'prunedRoamingNetwork'))) {
        // Redacted already: redacted further, its root still the effective tree of its commit.
        const prunedRn = requireObject(get(baseObj, 'prunedRoamingNetwork'), 'The prunedRoamingNetwork of the base');
        const algorithm = algorithmOfPrunedBase(baseObj, rootCommit);
        prunedTree(prunedRn, algorithm);
        const { pruned, removedAny } = pruneTargetsFromNode(prunedRn, 'roamingNetwork', algorithm, targetKeys);
        if (removedAny) set(segment, 'base', { ...baseObj, prunedRoamingNetwork: pruned });
    }

    const commitsArr = requireArray(get(segment, 'commits'), 'Archive segment commits');
    const erasedIso = toTimestamp(timeOf(erasedAt));
    const newCommits: JSONValue[] = [];
    const places = new ArchivePlaces(get(baseObj, 'roamingNetwork') ?? get(baseObj, 'prunedRoamingNetwork'));

    for (let i = 0; i < commitsArr.length; i++) {
        const commitObj = clone(requireObject(commitsArr[i], `Commit ${String(i)} in archive segment`));
        const csVal = get(commitObj, 'changeSet');

        if (!isObject(csVal) || !isArray(get(csVal, 'changes'))) {
            newCommits.push(commitObj);
            continue;
        }

        const matchedMap = new Map<string, ArchiveRedactionTarget>();
        for (const ch of get(csVal, 'changes') as readonly JSONValue[]) {
            if (!isObject(ch)) continue;

            for (const place of places.apply(ch))
                for (const t of targets)
                    if (isAtOrBelow(place, t.entityType, t.entityId)) matchedMap.set(`${t.entityType}\u0000${t.entityId}`, t);

            const rawEType = get(ch, 'entityType');
            const rawEId = get(ch, 'entityId');
            const eType = typeof rawEType === 'string' ? rawEType : undefined;
            const eId = typeof rawEId === 'string' ? rawEId : undefined;

            if (eType !== undefined && eId !== undefined && targetKeys.has(`${eType}\u0000${eId}`)) {
                matchedMap.set(`${eType}\u0000${eId}`, { entityType: eType, entityId: eId });
                continue;
            }

            for (const t of targets) {
                if (containsEntityId(get(ch, 'newValue'), t.entityId) || containsEntityId(get(ch, 'oldValue'), t.entityId))
                    matchedMap.set(`${t.entityType}\u0000${t.entityId}`, t);
            }
        }

        if (matchedMap.size > 0) {
            const orderedEntities = [...matchedMap.values()].sort(
                (a, b) => ordinal(a.entityType, b.entityType) || ordinal(a.entityId, b.entityId),
            );
            const stripped = without(without(commitObj, 'changeSet'), 'signatures');
            const redactedMeta: JSONObject = {
                erasedAt: erasedIso,
                entities: orderedEntities.map(t => ({ entityType: t.entityType, entityId: t.entityId })),
                ...(reason !== undefined && reason.trim() !== '' ? { reason: reason.trim() } : {}),
            };
            set(stripped, 'redacted', redactedMeta);
            newCommits.push(stripped);
        } else {
            newCommits.push(commitObj);
        }
    }

    set(segment, 'commits', newCommits);
    return segment;
}

function validateRedactedMetadata(value: JSONValue | undefined): void {
    const red = requireObject(value, 'A commit redaction record');
    onlyProperties(red, ['erasedAt', 'entities', 'reason'], 'A commit redaction record');
    requireTimestamp(red, 'erasedAt', 'Redaction erasedAt');
    const entities = requireArray(get(red, 'entities'), 'Redaction entities');
    if (entities.length === 0) throw new POIError('Redaction entities must be a non-empty array!', { code: 'ARCHIVE_INVALID' });
    for (const ent of entities) {
        const obj = requireObject(ent, 'A redacted entity reference');
        onlyProperties(obj, ['entityType', 'entityId'], 'A redacted entity reference');
        const et = requireString(obj, 'entityType');
        const ei = requireString(obj, 'entityId');
        if (et.trim() === '' || ei.trim() === '')
            throw new POIError('Invalid redacted entity reference!', { code: 'ARCHIVE_INVALID' });
    }
    const reason = optionalString(red, 'reason');
    if (reason?.trim() === '')
        throw new POIError('Redaction reason must be a non-empty string when present!', { code: 'ARCHIVE_INVALID' });
}

/**
 * Verifies an unredacted or GDPR-redacted `archiveSegment/v1` JSON document against `checkpoints`:
 * checks base ETag integrity (full or `prunedRoamingNetwork`), commit chain & checkpoint Merkle coverage of any redacted
 * commits, and any archived `checkpointPriceStatements` / `checkpointStatusStatements` Merkle roots (SPECIFICATION.md 10.6, 12.7).
 *
 * The checkpoints are read, not verified: their signatures and the trust in their signers are not checked here. Verify
 * them first (`verifyCheckpointLine`, `verifyCheckpointSignatures`), or the segment is proven only against what someone
 * claims are checkpoints.
 *
 * A batch of archived statements is checked against the root of its checkpoint only where that checkpoint is given. A
 * batch of a checkpoint not given is only read, but counted in `archivedPriceCheckpointCount` and
 * `archivedStatusCheckpointCount` all the same, as WWCP_POI3 counts it. Which batches were checked, the caller knows by
 * their `checkpointId`: those of the checkpoints it gave.
 */
export function verifyArchiveSegment(
    segmentValue: JSONValue,
    checkpoints: readonly (Checkpoint | JSONValue)[] = [],
    trace?: VerificationTrace,
): VerifiedArchiveSegment {
    return traced(trace, 'archive.integrity', () => checkSegment(segmentValue, checkpoints, false, trace));
}

/** Require a continuous authenticated checkpoint line covering the base, all commits and every supplied batch.
 * A later segment can begin with the previous segment's signed boundary head. Its earlier tree is outside this segment. */
export function verifyTrustedArchiveSegment(
    current: TrustContext | HistoricalTrustContext,
    segmentValue: JSONValue,
    evidence: readonly ArchiveCheckpointEvidence[],
    policy: Omit<HistoricalMeterPolicy, 'requirePublication'> = {},
    trace?: VerificationTrace,
): TrustedArchiveSegment {
    return traced(
        trace,
        'archive.verify',
        () => verifyWithAuthority(current, segmentValue, evidence, policy, trace),
        result => ({ commitId: result.endCommitId, evaluatedAt: current.evaluatedAt }),
    );
}

function verifyWithAuthority(
    current: TrustContext | HistoricalTrustContext,
    segmentValue: JSONValue,
    evidence: readonly ArchiveCheckpointEvidence[],
    policy: Omit<HistoricalMeterPolicy, 'requirePublication'>,
    trace?: VerificationTrace,
): TrustedArchiveSegment {
    if (current instanceof HistoricalTrustContext) current.assertActive();
    currentBudget()?.ensure('maxCheckpoints', evidence.length);
    if (evidence.length === 0)
        throw new POIError('A trusted archive requires authenticated checkpoints', { code: 'CHECKPOINT_MISSING' });

    const checked = evidence
        .map(({ checkpoint, operator }) =>
            verifyAuthorizedCheckpoint(
                current,
                checkpoint instanceof Checkpoint ? checkpoint : Checkpoint.parse(checkpoint),
                operator,
                policy,
                trace,
            ),
        )
        .sort((a, b) => a.checkpoint.sequence - b.checkpoint.sequence);
    const checkpoints = checked.map(item => item.checkpoint);
    verifyCheckpointLine(checkpoints);
    const result = checkSegment(segmentValue, checkpoints, true, trace);
    if (result.uncoveredCommitIds.length > 0)
        throw new POIError('The authenticated checkpoint line does not cover every archive commit', {
            code: 'ARCHIVE_COVERAGE_MISSING',
        });
    if (result.priceCoverage.missingCheckpointIds.length > 0 || result.statusCoverage.missingCheckpointIds.length > 0)
        throw new POIError('An archived statement batch lacks an authenticated checkpoint', { code: 'CHECKPOINT_MISSING' });

    if (current instanceof HistoricalTrustContext) current.assertActive();
    return {
        ...result,
        authorities: checked.map(({ checkpoint, signedBy, witnessedBy }) => ({
            checkpointId: checkpoint.id,
            signedBy,
            witnessedBy,
        })),
    };
}

function checkSegment(
    segmentValue: JSONValue,
    checkpoints: readonly (Checkpoint | JSONValue)[],
    authenticated: boolean,
    trace?: VerificationTrace,
): VerifiedArchiveSegment {
    currentBudget()?.ensure('maxCheckpoints', checkpoints.length);
    const segment = requireObject(segmentValue, 'An archive segment');
    onlyProperties(
        segment,
        ['@context', 'info', 'base', 'commits', 'checkpointPriceStatements', 'checkpointStatusStatements'],
        'An archive segment',
    );

    if (get(segment, '@context') !== undefined && get(segment, '@context') !== ARCHIVE_SEGMENT_CONTEXT)
        throw new POIError('Invalid archive segment @context!', { code: 'ARCHIVE_INVALID' });

    const info = parseArchiveSegmentInfo(get(segment, 'info'));
    const baseObj = requireObject(get(segment, 'base'), 'Archive segment base');
    onlyProperties(
        baseObj,
        [
            '@context',
            'timestamp',
            'commit',
            'roamingNetwork',
            'prunedRoamingNetwork',
            'hashAlgorithm',
            'effectiveLastChanges',
            'runtimeStatus',
            'epoch',
            'checkpoint',
            'attestations',
            'keyStatements',
        ],
        'An archive segment base',
    );

    const rootCommit = Commit.parse(get(baseObj, 'commit'));
    if (rootCommit.id !== info.rootId || rootCommit.revision !== info.fromRevision)
        throw new POIError('Archive segment base commit does not match info rootId / fromRevision!', { code: 'ARCHIVE_INVALID' });

    const hasFullRn = get(baseObj, 'roamingNetwork') !== undefined;
    const hasPrunedRn = get(baseObj, 'prunedRoamingNetwork') !== undefined;
    if (hasFullRn === hasPrunedRn)
        throw new POIError('Archive segment base must carry either roamingNetwork or prunedRoamingNetwork!', {
            code: 'ARCHIVE_INVALID',
        });

    let baseRedacted = false;
    if (hasFullRn) {
        const baseRn = RoamingNetwork.parse(get(baseObj, 'roamingNetwork'));
        if (baseRn.id !== rootCommit.roamingNetworkId || !baseRn.matchesCommitETags(rootCommit.eTags))
            throw new POIError('Archive segment base roamingNetwork does not match base commit ETags!', {
                code: 'ARCHIVE_ROOT_MISMATCH',
            });
    } else {
        baseRedacted = true;
        const prunedRn = requireObject(get(baseObj, 'prunedRoamingNetwork'), 'Archive segment base prunedRoamingNetwork');
        const hashAlg = algorithmOfPrunedBase(baseObj, rootCommit);
        const tree = prunedTree(prunedRn, hashAlg);
        const computedTag: ETag = { format: 'effectiveTree', algorithm: hashAlg, digest: tree.root };
        const expectedTag = rootCommit.eTags.find(e => e.format === 'effectiveTree' && e.algorithm === hashAlg);
        if (expectedTag === undefined || !sameETag(expectedTag, computedTag))
            throw new POIError('Redacted base prunedRoamingNetwork does not reconstruct base commit effectiveTree ETag!', {
                code: 'ARCHIVE_ROOT_MISMATCH',
            });
    }

    const commitsArr = requireArray(get(segment, 'commits'), 'Archive segment commits');
    currentBudget()?.ensure('maxArchiveCommits', commitsArr.length);
    if (commitsArr.length !== info.size)
        throw new POIError(
            `Archive segment commits count (${String(commitsArr.length)}) does not match info.size (${String(info.size)})!`,
            { code: 'ARCHIVE_INVALID' },
        );

    const redactedCommitIds: string[] = [];
    const commitLeavesById = new Map<string, CommitLeaf>();
    commitLeavesById.set(rootCommit.id, { commitId: rootCommit.id, eTags: rootCommit.eTags, revision: rootCommit.revision });

    let prevCommitId = rootCommit.id;
    let prevRevision = rootCommit.revision;
    const rnId = rootCommit.roamingNetworkId;

    for (let i = 0; i < commitsArr.length; i++) {
        const cObj = commitsArr[i];
        if (!isObject(cObj))
            throw new POIError(`Archive segment commit ${String(i)} must be a JSON object!`, { code: 'ARCHIVE_INVALID' });
        const expectedId = info.commitIds[i];
        const epoch = get(cObj, 'epoch');
        if (authenticated && (epoch === undefined ? 1 : epoch) !== rootCommit.epoch)
            throw new POIError('Archive commits must belong to the same epoch', { code: 'ARCHIVE_INVALID' });
        // Redacted where it names what was redacted, as WWCP_POI3 reads it.
        const isRedacted = isObject(get(cObj, 'redacted'));

        if (!isRedacted) {
            const parsedCommit = Commit.parse(cObj);
            if (
                parsedCommit.id !== expectedId ||
                parsedCommit.roamingNetworkId !== rnId ||
                parsedCommit.revision !== prevRevision + 1 ||
                !parsedCommit.parentIds.includes(prevCommitId)
            )
                throw new POIError(`Unredacted commit '${parsedCommit.id}' violates segment chain invariants!`, {
                    code: 'ARCHIVE_INVALID',
                });

            commitLeavesById.set(parsedCommit.id, {
                commitId: parsedCommit.id,
                eTags: parsedCommit.eTags,
                revision: parsedCommit.revision,
            });
            prevCommitId = parsedCommit.id;
            prevRevision = parsedCommit.revision;
        } else {
            if (get(cObj, 'changeSet') !== undefined || get(cObj, 'signatures') !== undefined)
                throw new POIError(`Redacted commit '${String(expectedId)}' must omit changeSet and signatures!`, {
                    code: 'ARCHIVE_INVALID',
                });

            onlyProperties(
                cObj,
                ['@id', '@context', 'roamingNetworkId', 'epoch', 'revision', 'eTags', 'parentIds', 'redacted'],
                'A redacted archive commit',
            );
            if (get(cObj, '@context') !== undefined && get(cObj, '@context') !== COMMIT_CONTEXT)
                throw new POIError('Invalid @context on redacted archived commit!', { code: 'ARCHIVE_INVALID' });

            const cid = requireString(cObj, '@id');
            if (!isLowerHex(cid) || ![64, 96, 128].includes(cid.length) || cid !== expectedId)
                throw new POIError(`Redacted commit @id '${cid}' does not match info.commitIds[${String(i)}]!`, {
                    code: 'ARCHIVE_INVALID',
                });

            if (requireString(cObj, 'roamingNetworkId') !== rnId)
                throw new POIError('Redacted commit roamingNetworkId mismatch!', { code: 'ARCHIVE_INVALID' });

            const rev = requireInteger(cObj, 'revision', 1);
            if (rev !== prevRevision + 1)
                throw new POIError(`Redacted commit '${cid}' revision mismatch!`, { code: 'ARCHIVE_INVALID' });

            const pArr = requireArray(get(cObj, 'parentIds'), 'Redacted commit parentIds').map(p => requireString({ p }, 'p'));
            if (pArr.length === 0 || !pArr.includes(prevCommitId))
                throw new POIError(`Redacted commit '${cid}' parentIds do not reference previous commit!`, {
                    code: 'ARCHIVE_INVALID',
                });

            const etags = parseETags(get(cObj, 'eTags'), true, 'Redacted commit eTags');
            if (etags.length === 0)
                throw new POIError(`Redacted commit '${cid}' must carry hex eTags!`, { code: 'ARCHIVE_INVALID' });

            validateRedactedMetadata(get(cObj, 'redacted'));

            redactedCommitIds.push(cid);
            commitLeavesById.set(cid, { commitId: cid, eTags: etags, revision: rev });
            prevCommitId = cid;
            prevRevision = rev;
        }
    }

    if (prevCommitId !== info.endId || prevRevision !== info.toRevision)
        throw new POIError('Archive segment does not terminate at info.endId / info.toRevision!', { code: 'ARCHIVE_INVALID' });

    const parsedCheckpoints = checkpoints
        .map(cp => (cp instanceof Checkpoint ? cp : Checkpoint.parse(cp)))
        .sort((a, b) => a.sequence - b.sequence);
    const { provenCommits, verifiedCheckpointIds } = checkCommitRoots(
        info,
        rootCommit,
        commitLeavesById,
        parsedCheckpoints,
        authenticated,
    );

    trace?.record('archive.commits', provenCommits.size === commitLeavesById.size ? 'valid' : 'not-proven', {
        commitId: info.endId,
        counted: provenCommits.size,
        required: commitLeavesById.size,
    });
    if (redactedCommitIds.some(cid => !provenCommits.has(cid)))
        throw new POIError('Every redacted commit in an archive segment must be proven by a checkpoint commits Merkle tree!', {
            code: 'ARCHIVE_COVERAGE_MISSING',
        });

    const cpById = new Map(parsedCheckpoints.map(cp => [cp.id, cp] as const));
    const priceCoverage = checkBatches(
        segment,
        cpById,
        authenticated,
        'price',
        value => PriceStatement.parse(value),
        priceStatementsRoot,
        trace,
    );
    const statusCoverage = checkBatches(
        segment,
        cpById,
        authenticated,
        'status',
        value => StatusStatement.parse(value),
        statusStatementsRoot,
        trace,
    );

    return {
        priceCoverage,
        statusCoverage,
        uncoveredCommitIds: [...commitLeavesById.keys()].filter(id => !provenCommits.has(id)),
        segmentNumber: info.number,
        rootCommitId: info.rootId,
        endCommitId: info.endId,
        fromRevision: info.fromRevision,
        toRevision: info.toRevision,
        baseRedacted,
        redactedCommitIds,
        verifiedCheckpointIds,
        archivedPriceCheckpointCount: priceCoverage.parsed,
        archivedStatusCheckpointCount: statusCoverage.parsed,
    };
}

type CommitLeaf = { commitId: string; eTags: readonly ETag[]; revision: number };

// §10.6. A checkpoint covers the slice since the preceding boundary. The first
// checkpoint may authenticate the segment base directly when earlier commits are absent.
function checkCommitRoots(
    info: ReturnType<typeof parseArchiveSegmentInfo>,
    rootCommit: Commit,
    commitLeavesById: ReadonlyMap<string, CommitLeaf>,
    parsedCheckpoints: readonly Checkpoint[],
    authenticated: boolean,
): {
    provenCommits: Set<string>;
    verifiedCheckpointIds: string[];
} {
    const rnId = rootCommit.roamingNetworkId;
    const verifiedCheckpointIds: string[] = [];
    const provenCommits = new Set<string>();
    let prevBoundaryId = info.rootId;
    // Index the first boundary once, preserving the original first-match semantics.
    const after = new Map<string, number>();
    info.commitIds.forEach((id, index) => {
        if (!after.has(id)) after.set(id, index + 1);
    });

    for (const cp of parsedCheckpoints) {
        const head = commitLeavesById.get(cp.commitId);
        if (authenticated) {
            if (
                head === undefined ||
                cp.roamingNetworkId !== rnId ||
                cp.epoch !== rootCommit.epoch ||
                cp.revision !== head.revision ||
                !sameETags(cp.eTags, head.eTags)
            )
                throw new POIError('Authenticated checkpoint head does not match the archive segment', {
                    code: 'CHECKPOINT_INVALID',
                });
            if (cp === parsedCheckpoints[0] && cp.commitId === info.rootId && info.fromRevision > 0) {
                // The signed head authenticates this base directly. Do not claim to have rebuilt its earlier Merkle tree.
                provenCommits.add(info.rootId);
                continue;
            }
        }
        if (head === undefined) continue;

        const slice: CommitLeaf[] = [];
        if (cp.commitId === info.rootId || (cp.isFinal && cp.commitId === prevBoundaryId)) {
            const single = commitLeavesById.get(cp.commitId);
            if (single !== undefined) slice.push(single);
        } else {
            if (cp.sequence === 0 && info.fromRevision === 0 && prevBoundaryId === info.rootId) {
                const genesisLeaf = commitLeavesById.get(info.rootId);
                if (genesisLeaf !== undefined) slice.push(genesisLeaf);
            }
            const start = prevBoundaryId === info.rootId ? 0 : (after.get(prevBoundaryId) ?? info.commitIds.length);
            for (let index = start; index < info.commitIds.length; index++) {
                const cid = info.commitIds[index];
                if (cid === undefined) break;
                const item = commitLeavesById.get(cid);
                if (item !== undefined) slice.push(item);
                if (cid === cp.commitId) break;
            }
        }

        if (slice.length !== cp.commits.size)
            throw new POIError(
                `Checkpoint '${cp.id}' commits size ${String(cp.commits.size)} does not match segment slice size ${String(slice.length)}!`,
                { code: 'ARCHIVE_ROOT_MISMATCH' },
            );

        const leafHashes = slice.map(l =>
            leafHash(
                cp.identificationHash,
                canonicalJSONBytes({
                    commitId: l.commitId,
                    eTags: l.eTags.map(e => etagToJSON(e, 'hex')),
                    revision: l.revision,
                }),
            ),
        );
        const computedRoot = merkleRootOfLeafHashes(cp.identificationHash, leafHashes);
        if (!bytesEqual(computedRoot, cp.commits.root))
            throw new POIError(`Checkpoint '${cp.id}' commits Merkle root does not match archive segment commits!`, {
                code: 'ARCHIVE_ROOT_MISMATCH',
            });

        for (const l of slice) provenCommits.add(l.commitId);

        verifiedCheckpointIds.push(cp.id);
        prevBoundaryId = cp.commitId;
    }

    return { provenCommits, verifiedCheckpointIds };
}

// Parse every batch even when its checkpoint is absent. Only a matching root
// contributes to integrity coverage. Authority requires a verified checkpoint line.
function checkBatches<T>(
    segment: JSONObject,
    cpById: ReadonlyMap<string, Checkpoint>,
    authenticated: boolean,
    kind: 'price' | 'status',
    parse: (value: JSONValue) => T,
    root: (statements: T[], algorithm: HashAlgorithm) => { size: number; root: Uint8Array },
    trace?: VerificationTrace,
): ArchiveVerificationCoverage {
    const field = kind === 'price' ? 'priceStatements' : 'statusStatements';
    const name = kind === 'price' ? 'checkpointPriceStatements' : 'checkpointStatusStatements';
    const raw = get(segment, name);
    const batches = raw === undefined ? [] : requireArray(raw, name);
    // Omitted when empty, so that a segment is written in one way only (10.6).
    if (raw !== undefined && batches.length === 0)
        throw new POIError(`${name} must be a non-empty array when present!`, { code: 'ARCHIVE_INVALID' });

    const missing: string[] = [];
    for (const entry of batches) {
        const batch = requireObject(entry, `An archived ${field} entry`);
        onlyProperties(batch, ['checkpointId', field], `An archived ${field} entry`);
        const cpId = requireString(batch, 'checkpointId');
        const statements = requireArray(get(batch, field), `Archived ${field}`);
        if (statements.length === 0)
            throw new POIError(`Archived ${field} for checkpoint '${cpId}' must be non-empty!`, { code: 'ARCHIVE_INVALID' });

        const parsed = statements.map(s => parse(s));
        const cp = cpById.get(cpId);
        if (cp !== undefined) {
            const alg = hashAlgorithmOfIdentification(cp.id);
            const computed = root(parsed, alg);
            if (cp[field]?.size !== computed.size || !bytesEqual(computed.root, cp[field].root))
                throw new POIError(`Archived ${field} root mismatch for checkpoint '${cp.id}'!`, {
                    code: 'ARCHIVE_ROOT_MISMATCH',
                });
        } else missing.push(cpId);
        trace?.record('archive.batch', cp === undefined ? 'missing' : 'valid', {
            checkpointId: cpId,
            disposition: kind,
            reasonCode: cp === undefined ? 'CHECKPOINT_MISSING' : undefined,
        });
    }

    const integrityVerified = batches.length - missing.length;
    return {
        supplied: batches.length,
        parsed: batches.length,
        integrityVerified,
        authorityVerified: authenticated ? integrityVerified : 0,
        missingCheckpointIds: [...new Set(missing)],
    };
}
