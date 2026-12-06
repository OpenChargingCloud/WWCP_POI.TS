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

import { onlyProperties, optionalString, requireArray, requireInteger, requireObject, requireString, requireTimestamp, timeOf, toTimestamp } from '../common.ts';
import { canonicalJSONBytes, ordinal }                    from '../json/canonical.ts';
import { clone, get, isArray, isObject, set, without, type JSONObject, type JSONValue } from '../json/value.ts';
import { bytesEqual, isLowerHex, toHex }                  from '../encoding/text.ts';
import { hashAlgorithmOfIdentification, isHashAlgorithm, type HashAlgorithm } from '../crypto/hash.ts';
import { etagToJSON, parseETags, sameETag, type ETag }    from '../etags.ts';
import { auditPath, leafHash, merkleRootOfLeafHashes, merkleTreeHeadToJSON } from '../merkle.ts';
import { ARCHIVE_SEGMENT_CONTEXT, parseArchiveSegmentInfo } from '../history/archive.ts';
import { COMMIT_CONTEXT, Commit }                         from '../history/commit.ts';
import { Checkpoint }                                     from '../history/checkpoint.ts';
import { RoamingNetwork }                                 from '../network/roamingNetwork.ts';
import { CHILD_ARRAYS, entityDigest, prunedTree, skeleton, type TreeNodeKind } from '../network/tree.ts';
import { PriceStatement, priceStatementsRoot }            from '../proofs/priceStatement.ts';
import { StatusStatement, statusStatementsRoot }          from '../proofs/statusStatement.ts';
import { POIError }                                       from '../errors.ts';


/** One entity targeted for GDPR Art. 17 erasure inside an `archiveSegment/v1` (SPECIFICATION.md 10.6, 10.7 p. 1). */
export interface ArchiveRedactionTarget {
    readonly entityType: string;
    readonly entityId:   string;
}

/** Verification summary of an unredacted or GDPR-redacted `archiveSegment/v1`. */
export interface VerifiedArchiveSegment {
    readonly segmentNumber:                 number;
    readonly rootCommitId:                  string;
    readonly endCommitId:                   string;
    readonly fromRevision:                  number;
    readonly toRevision:                    number;
    readonly baseRedacted:                  boolean;
    readonly redactedCommitIds:             readonly string[];
    /** The checkpoints given whose commits Merkle tree the segment's commits match. */
    readonly verifiedCheckpointIds:         readonly string[];
    /**
     * The batches of archived price statements, as WWCP_POI3 counts them: also those of a checkpoint not given, whose
     * root nothing checked.
     */
    readonly archivedPriceCheckpointCount:  number;
    /** The batches of archived status statements, counted as those of price statements. */
    readonly archivedStatusCheckpointCount: number;
}


const ARRAY_ENTITY_TYPES: Readonly<Record<string, readonly string[]>> = {
    chargingStationOperators:          [ 'ChargingStationOperator' ],
    chargingPools:                     [ 'ChargingPool' ],
    chargingStations:                  [ 'ChargingStation' ],
    EVSEs:                             [ 'EVSE' ],
    chargingTariffs:                   [ 'ChargingTariff' ],
    EVSETemplates:                     [ 'EVSETemplate' ],
    chargingStationTemplates:          [ 'ChargingStationTemplate' ],
    chargingPoolTemplates:             [ 'ChargingPoolTemplate' ],
    chargingTariffTemplates:           [ 'ChargingTariffTemplate' ],
    energyMeterTemplates:              [ 'EnergyMeterTemplate' ],
    EVSEGroups:                        [ 'EVSEGroup' ],
    chargingStationGroups:             [ 'ChargingStationGroup' ],
    chargingPoolGroups:                [ 'ChargingPoolGroup' ],
    chargingTariffGroups:              [ 'ChargingTariffGroup' ],
    energyMeterGroups:                 [ 'EnergyMeterGroup' ],
    chargingTariffOffers:              [ 'ChargingTariffOffer' ],
    parkingSpaces:                     [ 'ParkingSpace' ],
    eMobilityProviders:                [ 'EMobilityProvider' ],
    gridOperators:                     [ 'GridOperator' ],
    gridConnectionPoints:              [ 'GridConnectionPoint' ],
    parkingOperators:                  [ 'ParkingOperator' ],
    parkingGarages:                    [ 'ParkingGarage' ],
    parkingSensors:                    [ 'ParkingSensor' ],
    parkingSpaceTemplates:             [ 'ParkingSpaceTemplate' ],
    parkingSpaceGroups:                [ 'ParkingSpaceGroup' ],
    parkingProducts:                   [ 'ParkingProduct' ],
    chargingStationManufacturers:      [ 'ChargingStationManufacturer' ],
    chargingStationModels:             [ 'ChargingStationModel' ],
    energyMeterManufacturers:          [ 'EnergyMeterManufacturer' ],
    energyMeterModels:                 [ 'EnergyMeterModel' ],
    transparencySoftwareManufacturers: [ 'TransparencySoftwareManufacturer' ],
    transparencySoftware:              [ 'TransparencySoftware' ],
    conformityAssessmentBodies:        [ 'ConformityAssessmentBody' ],
    certificates:                      [ 'ConformityCertificate', 'Certificate' ],
};

function matchesTargetInArray(childArrayName: string, childId: string, targetKeys: ReadonlySet<string>): boolean {
    const types = ARRAY_ENTITY_TYPES[childArrayName];
    if (types !== undefined) {
        for (const t of types)
            if (targetKeys.has(`${t}\u0000${childId}`))
                return true;
    }
    for (const entry of targetKeys) {
        if (entry.endsWith(`\u0000${childId}`))
            return true;
    }
    return false;
}

function containsEntityId(value: JSONValue | undefined, targetId: string): boolean {
    if (value === undefined || value === null)
        return false;
    if (isObject(value)) {
        if (get(value, '@id') === targetId)
            return true;
        for (const v of Object.values(value))
            if (containsEntityId(v, targetId))
                return true;
        return false;
    }
    if (isArray(value))
        return value.some(item => containsEntityId(item, targetId));
    return false;
}

function pruneTargetsFromNode(fullEntity:  JSONObject,
                              currentKind: TreeNodeKind,
                              algorithm:   HashAlgorithm,
                              targetKeys:  ReadonlySet<string>): { pruned: JSONObject; removedAny: boolean } {

    let removedAny = false;
    const result   = clone(skeleton(fullEntity, currentKind, algorithm));

    for (const [ arrName, childKind ] of Object.entries(CHILD_ARRAYS[currentKind])) {
        const rawArr = get(fullEntity, arrName);
        if (!isArray(rawArr) || rawArr.length === 0 || !rawArr.every(isObject))
            continue;

        const keptIndices:   number[] = [];
        const childEntities: JSONObject[] = [];
        let removedHere = false;

        for (let i = 0; i < rawArr.length; i++) {
            const childObj = rawArr[i];
            if (childObj === undefined)
                continue;
            const rawChildId = get(childObj, '@id');
            const childId    = typeof rawChildId === 'string' ? rawChildId : '';

            if (childId.length > 0 && matchesTargetInArray(arrName, childId, targetKeys)) {
                removedHere = true;
                removedAny  = true;
                continue;
            }

            if (Object.keys(CHILD_ARRAYS[childKind]).length > 0) {
                const nested = pruneTargetsFromNode(childObj, childKind, algorithm, targetKeys);
                keptIndices.push(i);
                childEntities.push(nested.pruned);
                if (nested.removedAny) {
                    removedHere = true;
                    removedAny  = true;
                }
            }
            else {
                keptIndices.push(i);
                childEntities.push(clone(childObj));
            }
        }

        if (!removedHere) {
            set(result, arrName, clone(rawArr));
        }
        else if (keptIndices.length === 0) {
            const leafHashes = rawArr.map(c => entityDigest(c, childKind, algorithm));
            set(result, arrName, merkleTreeHeadToJSON({
                root: merkleRootOfLeafHashes(algorithm, leafHashes),
                size: leafHashes.length,
            }));
        }
        else {
            const leafHashes = rawArr.map(c => entityDigest(c, childKind, algorithm));
            const leaves: JSONObject[] = [];
            for (let k = 0; k < keptIndices.length; k++) {
                const idx = keptIndices[k];
                const ent = childEntities[k];
                if (idx === undefined || ent === undefined)
                    continue;
                leaves.push({
                    '@index':     idx,
                    '@auditPath': auditPath(algorithm, leafHashes, idx).map(h => toHex(h)),
                    '@entity':    ent,
                });
            }
            set(result, arrName, {
                '@size':   leafHashes.length,
                '@leaves': leaves,
            });
        }
    }

    return { pruned: result, removedAny };

}


/**
 * Redacts all occurrences of `targets` from an `archiveSegment/v1` JSON document while preserving `base.commit.eTags`
 * (via `base.prunedRoamingNetwork`) and `{ @id, revision, eTags, parentIds }` on redacted commits so checkpoint Merkle
 * verification under SPECIFICATION.md sections 10.4 and 10.6 continues to hold.
 */
export function redactArchiveSegment(segmentValue: JSONValue,
                                     targets:      readonly ArchiveRedactionTarget[],
                                     erasedAt:     number | Date | string,
                                     reason?:      string): JSONObject {

    const segment = clone(requireObject(segmentValue, 'An archive segment'));
    if (targets.length === 0)
        throw new POIError('Archive redaction requires at least one target!');

    const targetKeys = new Set<string>();
    for (const t of targets) {
        if (typeof t.entityType !== 'string' || t.entityType.trim() === '' || t.entityType.trim() !== t.entityType ||
            typeof t.entityId   !== 'string' || t.entityId.trim()   === '' || t.entityId.trim()   !== t.entityId)
            throw new POIError('Invalid archive redaction target!');
        targetKeys.add(`${t.entityType}\u0000${t.entityId}`);
    }

    const baseObj    = requireObject(get(segment, 'base'), 'The base of an archive segment');
    const rootCommit = Commit.parse(get(baseObj, 'commit'));

    if (isObject(get(baseObj, 'roamingNetwork'))) {
        const parsedRn   = RoamingNetwork.parse(get(baseObj, 'roamingNetwork'));
        const effTreeTag = rootCommit.eTags.find(e => e.format === 'effectiveTree');
        if (effTreeTag === undefined)
            throw new POIError('Base commit has no effectiveTree ETag!');

        const { pruned, removedAny } = pruneTargetsFromNode(parsedRn.effectiveContent, 'roamingNetwork', effTreeTag.algorithm, targetKeys);
        if (removedAny) {
            const newBase = without(baseObj, 'roamingNetwork');
            set(newBase, 'hashAlgorithm',        effTreeTag.algorithm);
            set(newBase, 'prunedRoamingNetwork', pruned);
            set(segment, 'base', newBase);
        }
    }

    const commitsArr = requireArray(get(segment, 'commits'), 'Archive segment commits');
    const erasedIso  = toTimestamp(timeOf(erasedAt));
    const newCommits: JSONValue[] = [];

    for (let i = 0; i < commitsArr.length; i++) {
        const commitObj = clone(requireObject(commitsArr[i], `Commit ${String(i)} in archive segment`));
        const csVal     = get(commitObj, 'changeSet');

        if (!isObject(csVal) || !isArray(get(csVal, 'changes'))) {
            newCommits.push(commitObj);
            continue;
        }

        const matchedMap = new Map<string, ArchiveRedactionTarget>();
        for (const ch of (get(csVal, 'changes') as readonly JSONValue[])) {
            if (!isObject(ch))
                continue;
            const rawEType = get(ch, 'entityType');
            const rawEId   = get(ch, 'entityId');
            const eType    = typeof rawEType === 'string' ? rawEType : undefined;
            const eId      = typeof rawEId   === 'string' ? rawEId   : undefined;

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
            const orderedEntities = [ ...matchedMap.values() ].sort((a, b) =>
                ordinal(a.entityType, b.entityType) || ordinal(a.entityId, b.entityId)
            );
            const stripped = without(without(commitObj, 'changeSet'), 'signatures');
            const redactedMeta: JSONObject = {
                erasedAt: erasedIso,
                entities: orderedEntities.map(t => ({ entityType: t.entityType, entityId: t.entityId })),
                ...(reason !== undefined && reason.trim() !== '' ? { reason: reason.trim() } : {}),
            };
            set(stripped, 'redacted', redactedMeta);
            newCommits.push(stripped);
        }
        else {
            newCommits.push(commitObj);
        }
    }

    set(segment, 'commits', newCommits);
    return segment;

}


function validateRedactedMetadata(value: JSONValue | undefined): void {
    const red = requireObject(value, 'A commit redaction record');
    onlyProperties(red, [ 'erasedAt', 'entities', 'reason' ], 'A commit redaction record');
    requireTimestamp(red, 'erasedAt', 'Redaction erasedAt');
    const entities = requireArray(get(red, 'entities'), 'Redaction entities');
    if (entities.length === 0)
        throw new POIError('Redaction entities must be a non-empty array!');
    for (const ent of entities) {
        const obj = requireObject(ent, 'A redacted entity reference');
        onlyProperties(obj, [ 'entityType', 'entityId' ], 'A redacted entity reference');
        const et = requireString(obj, 'entityType');
        const ei = requireString(obj, 'entityId');
        if (et.trim() === '' || ei.trim() === '')
            throw new POIError('Invalid redacted entity reference!');
    }
    const reason = optionalString(red, 'reason');
    if (reason?.trim() === '')
        throw new POIError('Redaction reason must be a non-empty string when present!');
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
export function verifyArchiveSegment(segmentValue: JSONValue,
                                     checkpoints:  readonly (Checkpoint | JSONValue)[] = []): VerifiedArchiveSegment {

    const segment = requireObject(segmentValue, 'An archive segment');
    onlyProperties(segment, [ '@context', 'info', 'base', 'commits', 'checkpointPriceStatements', 'checkpointStatusStatements' ], 'An archive segment');

    if (get(segment, '@context') !== undefined && get(segment, '@context') !== ARCHIVE_SEGMENT_CONTEXT)
        throw new POIError('Invalid archive segment @context!');

    const info       = parseArchiveSegmentInfo(get(segment, 'info'));
    const baseObj    = requireObject(get(segment, 'base'), 'Archive segment base');
    onlyProperties(baseObj, [ '@context', 'timestamp', 'commit', 'roamingNetwork', 'prunedRoamingNetwork', 'hashAlgorithm',
                              'effectiveLastChanges', 'runtimeStatus', 'epoch', 'checkpoint', 'attestations', 'keyStatements' ],
                   'An archive segment base');

    const rootCommit = Commit.parse(get(baseObj, 'commit'));
    if (rootCommit.id !== info.rootId || rootCommit.revision !== info.fromRevision)
        throw new POIError('Archive segment base commit does not match info rootId / fromRevision!');

    const hasFullRn   = get(baseObj, 'roamingNetwork')       !== undefined;
    const hasPrunedRn = get(baseObj, 'prunedRoamingNetwork') !== undefined;
    if (hasFullRn === hasPrunedRn)
        throw new POIError('Archive segment base must carry either roamingNetwork or prunedRoamingNetwork!');

    let baseRedacted = false;
    if (hasFullRn) {
        const baseRn = RoamingNetwork.parse(get(baseObj, 'roamingNetwork'));
        if (baseRn.id !== rootCommit.roamingNetworkId || !baseRn.matchesCommitETags(rootCommit.eTags))
            throw new POIError('Archive segment base roamingNetwork does not match base commit ETags!');
    }
    else {
        baseRedacted    = true;
        const prunedRn  = requireObject(get(baseObj, 'prunedRoamingNetwork'), 'Archive segment base prunedRoamingNetwork');
        const hashAlg   = get(baseObj, 'hashAlgorithm');
        if (!isHashAlgorithm(hashAlg))
            throw new POIError("Redacted archive segment base requires a valid 'hashAlgorithm'!");

        const tree        = prunedTree(prunedRn, hashAlg);
        const computedTag: ETag = { format: 'effectiveTree', algorithm: hashAlg, digest: tree.root };
        const expectedTag = rootCommit.eTags.find(e => e.format === 'effectiveTree' && e.algorithm === hashAlg);
        if (expectedTag === undefined || !sameETag(expectedTag, computedTag))
            throw new POIError('Redacted base prunedRoamingNetwork does not reconstruct base commit effectiveTree ETag!');
    }

    const commitsArr        = requireArray(get(segment, 'commits'), 'Archive segment commits');
    if (commitsArr.length !== info.size)
        throw new POIError(`Archive segment commits count (${String(commitsArr.length)}) does not match info.size (${String(info.size)})!`);

    const redactedCommitIds: string[] = [];
    const commitLeavesById  = new Map<string, { commitId: string; eTags: readonly ETag[]; revision: number }>();
    commitLeavesById.set(rootCommit.id, { commitId: rootCommit.id, eTags: rootCommit.eTags, revision: rootCommit.revision });

    let prevCommitId = rootCommit.id;
    let prevRevision = rootCommit.revision;
    const rnId       = rootCommit.roamingNetworkId;

    for (let i = 0; i < commitsArr.length; i++) {
        const cObj         = commitsArr[i];
        if (!isObject(cObj))
            throw new POIError(`Archive segment commit ${String(i)} must be a JSON object!`);
        const expectedId   = info.commitIds[i];
        // Redacted where it names what was redacted, as WWCP_POI3 reads it.
        const isRedacted   = isObject(get(cObj, 'redacted'));

        if (!isRedacted) {
            const parsedCommit = Commit.parse(cObj);
            if (parsedCommit.id               !== expectedId       ||
                parsedCommit.roamingNetworkId !== rnId             ||
                parsedCommit.revision         !== prevRevision + 1 ||
                !parsedCommit.parentIds.includes(prevCommitId))
                throw new POIError(`Unredacted commit '${parsedCommit.id}' violates segment chain invariants!`);

            commitLeavesById.set(parsedCommit.id, { commitId: parsedCommit.id, eTags: parsedCommit.eTags, revision: parsedCommit.revision });
            prevCommitId = parsedCommit.id;
            prevRevision = parsedCommit.revision;
        }
        else {
            if (get(cObj, 'changeSet') !== undefined || get(cObj, 'signatures') !== undefined)
                throw new POIError(`Redacted commit '${String(expectedId)}' must omit changeSet and signatures!`);

            onlyProperties(cObj, [ '@id', '@context', 'roamingNetworkId', 'epoch', 'revision', 'eTags', 'parentIds', 'redacted' ], 'A redacted archive commit');
            if (get(cObj, '@context') !== undefined && get(cObj, '@context') !== COMMIT_CONTEXT)
                throw new POIError('Invalid @context on redacted archived commit!');

            const cid = requireString(cObj, '@id');
            if (!isLowerHex(cid) || ![ 64, 96, 128 ].includes(cid.length) || cid !== expectedId)
                throw new POIError(`Redacted commit @id '${cid}' does not match info.commitIds[${String(i)}]!`);

            if (requireString(cObj, 'roamingNetworkId') !== rnId)
                throw new POIError('Redacted commit roamingNetworkId mismatch!');

            const rev = requireInteger(cObj, 'revision', 1);
            if (rev !== prevRevision + 1)
                throw new POIError(`Redacted commit '${cid}' revision mismatch!`);

            const pArr = requireArray(get(cObj, 'parentIds'), 'Redacted commit parentIds').map(p => requireString({ p }, 'p'));
            if (pArr.length === 0 || !pArr.includes(prevCommitId))
                throw new POIError(`Redacted commit '${cid}' parentIds do not reference previous commit!`);

            const etags = parseETags(get(cObj, 'eTags'), true, 'Redacted commit eTags');
            if (etags.length === 0)
                throw new POIError(`Redacted commit '${cid}' must carry hex eTags!`);

            validateRedactedMetadata(get(cObj, 'redacted'));

            redactedCommitIds.push(cid);
            commitLeavesById.set(cid, { commitId: cid, eTags: etags, revision: rev });
            prevCommitId = cid;
            prevRevision = rev;
        }
    }

    if (prevCommitId !== info.endId || prevRevision !== info.toRevision)
        throw new POIError('Archive segment does not terminate at info.endId / info.toRevision!');

    const parsedCheckpoints = checkpoints.map(cp => cp instanceof Checkpoint ? cp : Checkpoint.parse(cp))
                                         .sort((a, b) => a.sequence - b.sequence);
    const verifiedCheckpointIds: string[] = [];
    const provenCommits          = new Set<string>();
    let prevBoundaryId           = info.rootId;

    for (const cp of parsedCheckpoints) {
        if (!commitLeavesById.has(cp.commitId))
            continue;

        const slice: { commitId: string; eTags: readonly ETag[]; revision: number }[] = [];
        if (cp.commitId === info.rootId || (cp.isFinal && cp.commitId === prevBoundaryId)) {
            const single = commitLeavesById.get(cp.commitId);
            if (single !== undefined)
                slice.push(single);
        }
        else {
            if (cp.sequence === 0 && info.fromRevision === 0 && prevBoundaryId === info.rootId) {
                const genesisLeaf = commitLeavesById.get(info.rootId);
                if (genesisLeaf !== undefined)
                    slice.push(genesisLeaf);
            }
            let collecting = prevBoundaryId === info.rootId;
            for (const cid of info.commitIds) {
                if (!collecting) {
                    if (cid === prevBoundaryId)
                        collecting = true;
                    continue;
                }
                const item = commitLeavesById.get(cid);
                if (item !== undefined)
                    slice.push(item);
                if (cid === cp.commitId)
                    break;
            }
        }

        if (slice.length !== cp.commits.size)
            throw new POIError(`Checkpoint '${cp.id}' commits size ${String(cp.commits.size)} does not match segment slice size ${String(slice.length)}!`);

        const leafHashes = slice.map(l => leafHash(cp.identificationHash, canonicalJSONBytes({
            commitId: l.commitId,
            eTags:    l.eTags.map(e => etagToJSON(e, 'hex')),
            revision: l.revision,
        })));
        const computedRoot = merkleRootOfLeafHashes(cp.identificationHash, leafHashes);
        if (!bytesEqual(computedRoot, cp.commits.root))
            throw new POIError(`Checkpoint '${cp.id}' commits Merkle root does not match archive segment commits!`);

        for (const l of slice)
            provenCommits.add(l.commitId);

        verifiedCheckpointIds.push(cp.id);
        prevBoundaryId = cp.commitId;
    }

    if (redactedCommitIds.some(cid => !provenCommits.has(cid)))
        throw new POIError('Every redacted commit in an archive segment must be proven by a checkpoint commits Merkle tree!');

    const cpById = new Map(parsedCheckpoints.map(cp => [ cp.id, cp ] as const));

    let archivedPriceCount = 0;
    const rawPriceBatches  = get(segment, 'checkpointPriceStatements');
    if (rawPriceBatches !== undefined) {
        for (const entry of requireArray(rawPriceBatches, 'checkpointPriceStatements')) {
            const eObj  = requireObject(entry, 'An archived priceStatements entry');
            onlyProperties(eObj, [ 'checkpointId', 'priceStatements' ], 'An archived priceStatements entry');
            const cpId  = requireString(eObj, 'checkpointId');
            const stArr = requireArray(get(eObj, 'priceStatements'), 'Archived priceStatements');
            if (stArr.length === 0)
                throw new POIError(`Archived priceStatements for checkpoint '${cpId}' must be non-empty!`);

            const parsed = stArr.map(s => PriceStatement.parse(s));
            const cp     = cpById.get(cpId);
            if (cp !== undefined) {
                const alg      = hashAlgorithmOfIdentification(cp.id);
                const computed = priceStatementsRoot(parsed, alg);
                if (cp.priceStatements?.size !== computed.size || !bytesEqual(computed.root, cp.priceStatements.root))
                    throw new POIError(`Archived priceStatements root mismatch for checkpoint '${cp.id}'!`);
            }
            archivedPriceCount++;
        }
    }

    let archivedStatusCount = 0;
    const rawStatusBatches  = get(segment, 'checkpointStatusStatements');
    if (rawStatusBatches !== undefined) {
        for (const entry of requireArray(rawStatusBatches, 'checkpointStatusStatements')) {
            const eObj  = requireObject(entry, 'An archived statusStatements entry');
            onlyProperties(eObj, [ 'checkpointId', 'statusStatements' ], 'An archived statusStatements entry');
            const cpId  = requireString(eObj, 'checkpointId');
            const stArr = requireArray(get(eObj, 'statusStatements'), 'Archived statusStatements');
            if (stArr.length === 0)
                throw new POIError(`Archived statusStatements for checkpoint '${cpId}' must be non-empty!`);

            const parsed = stArr.map(s => StatusStatement.parse(s));
            const cp     = cpById.get(cpId);
            if (cp !== undefined) {
                const alg      = hashAlgorithmOfIdentification(cp.id);
                const computed = statusStatementsRoot(parsed, alg);
                if (cp.statusStatements?.size !== computed.size || !bytesEqual(computed.root, cp.statusStatements.root))
                    throw new POIError(`Archived statusStatements root mismatch for checkpoint '${cp.id}'!`);
            }
            archivedStatusCount++;
        }
    }

    return {
        segmentNumber:                 info.number,
        rootCommitId:                  info.rootId,
        endCommitId:                   info.endId,
        fromRevision:                  info.fromRevision,
        toRevision:                    info.toRevision,
        baseRedacted,
        redactedCommitIds,
        verifiedCheckpointIds,
        archivedPriceCheckpointCount:  archivedPriceCount,
        archivedStatusCheckpointCount: archivedStatusCount,
    };

}
