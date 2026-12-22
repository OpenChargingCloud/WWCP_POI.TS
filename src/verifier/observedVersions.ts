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
import { canonicalJSONBytes, prettyJSON } from '../json/canonical.ts';
import { hash } from '../crypto/hash.ts';
import { toHex } from '../encoding/text.ts';
import type { JSONValue } from '../json/value.ts';
import type { ChargingStationProof } from '../proofs/stationProof.ts';
import type { Checkpoint } from '../history/checkpoint.ts';
import type { PriceStatement } from '../proofs/priceStatement.ts';
import { currentBudget } from '../verificationBudget.ts';
import { POIError } from '../errors.ts';

/** Authenticated observations supplied by the caller, never imported success flags. Comparison grants no authority. */
export interface VersionObservation {
    readonly kind: 'station' | 'checkpoint' | 'price' | 'live' | 'policy';
    readonly chain: string;
    readonly epoch: string;
    readonly position: number;
    readonly digest: string;
    readonly revision?: number;
    readonly previous?: string;
    readonly identity?: string;
    readonly original: string;
    readonly final?: boolean;
    readonly rootDigest?: string;
}
export interface VersionConflict {
    readonly code: 'fork' | 'identity' | 'link';
    readonly kind: VersionObservation['kind'];
    readonly chain: string;
    readonly epoch: string;
    readonly position: number;
    readonly known: string;
    readonly incoming: string;
    readonly original: string;
    readonly observedAt: number;
}
export interface ObservedVersions {
    readonly version: 1;
    readonly capacity?: number;
    readonly points: readonly VersionObservation[];
    readonly transitions?: readonly {
        readonly id: string;
        readonly sequence: number;
        readonly fromPolicyId: string;
        readonly toPolicyId: string;
        readonly fromEpoch: number;
        readonly toEpoch: number;
        readonly original: string;
    }[];
    readonly heads: Readonly<Record<string, { readonly epoch: string; readonly position: number; readonly digest: string }>>;
    readonly conflicts: readonly VersionConflict[];
}
export interface VersionIssue {
    readonly code: 'fork' | 'identity' | 'link' | 'known-fork' | 'rollback' | 'continuity-missing' | 'epoch-transition';
    readonly kind: VersionObservation['kind'];
    readonly chain: string;
    readonly detail: string;
}
export interface VersionComparison {
    readonly accepted: boolean;
    readonly status: 'first-seen' | 'matches' | 'advanced' | 'historical' | 'rejected';
    readonly issues: readonly VersionIssue[];
    readonly state: ObservedVersions;
}
function capacityOf(capacity = 4096): number {
    if (!Number.isSafeInteger(capacity) || capacity < 1 || capacity > 65_536)
        throw new POIError('Invalid observed history capacity', { code: 'INVALID_POLICY' });
    return capacity;
}

export function emptyObservedVersions(capacity?: number): ObservedVersions {
    return {
        version: 1,
        ...(capacity === undefined ? {} : { capacity: capacityOf(capacity) }),
        points: [],
        heads: {},
        conflicts: [],
    };
}
export function observedVersionsChecksum(value: JSONValue): string {
    return toHex(hash('sha256', canonicalJSONBytes(value)));
}
function key(point: Pick<VersionObservation, 'kind' | 'chain'>): string {
    return JSON.stringify([point.kind, point.chain]);
}
function coordinate(point: VersionObservation): string {
    return JSON.stringify([point.kind, point.chain, point.epoch, point.position]);
}
function digest(value: string): boolean {
    return /^(?:[0-9a-f]{64}|[0-9a-f]{96}|[0-9a-f]{128})$/u.test(value);
}
function isSchema(value: unknown): boolean {
    return value === 1;
}
function valid(point: VersionObservation): void {
    if (
        !['station', 'checkpoint', 'price', 'live', 'policy'].includes(point.kind) ||
        point.chain.length === 0 ||
        point.chain.length > 2048 ||
        point.epoch.length > 128 ||
        !Number.isSafeInteger(point.position) ||
        point.position < 0 ||
        !digest(point.digest) ||
        (point.previous !== undefined && !digest(point.previous)) ||
        (point.identity !== undefined && !digest(point.identity)) ||
        (point.revision !== undefined && (!Number.isSafeInteger(point.revision) || point.revision < 0)) ||
        typeof point.original !== 'string' ||
        point.original.length === 0 ||
        point.original.length > 4 * 1024 * 1024
    )
        throw new POIError('Invalid observed version');
}
/** Deterministic negative constraints. Current selection is monotonic; historical inspection permits older coordinates, never contradictory ones. */
export function compareObservedVersions(
    before: ObservedVersions,
    candidates: readonly VersionObservation[],
    mode: 'current' | 'historical',
    observedAt: number,
): VersionComparison {
    const capacity = capacityOf(before.capacity);
    if (
        !isSchema(before.version) ||
        !Number.isFinite(observedAt) ||
        before.points.length > capacity ||
        before.conflicts.length > 128 ||
        candidates.length > 65_536
    )
        throw new POIError('Invalid observed history');
    const points = new Map<string, VersionObservation>();
    const identities = new Map<string, VersionObservation>();
    const children = new Map<string, VersionObservation>();
    const byDigest = new Map<string, VersionObservation>();
    const highest = new Map<string, VersionObservation>();
    const closedEpochs = new Map<string, VersionObservation>();
    const epochs = new Map<string, Set<string>>();
    const groupKey = (point: VersionObservation): string => JSON.stringify([point.kind, point.chain, point.epoch]);
    const linkKey = (point: VersionObservation, id?: string): string => JSON.stringify([groupKey(point), id]);
    const index = (point: VersionObservation): void => {
        points.set(coordinate(point), point);
        if (point.identity !== undefined) identities.set(key(point), point);
        if (point.kind === 'live' && point.previous !== undefined) children.set(linkKey(point, point.previous), point);
        byDigest.set(linkKey(point, point.digest), point);
        if (
            point.kind === 'checkpoint' &&
            point.final === true &&
            (closedEpochs.get(groupKey(point))?.position ?? Infinity) > point.position
        )
            closedEpochs.set(groupKey(point), point);
    };
    for (const point of before.points) {
        currentBudget()?.poll();
        valid(point);
        if (points.has(coordinate(point))) throw new POIError('Duplicate observed coordinate');
        index(point);
        if ((highest.get(groupKey(point))?.position ?? -1) < point.position) highest.set(groupKey(point), point);
    }
    const conflicts = [...before.conflicts],
        issues: VersionIssue[] = [];
    const heads = { ...before.heads };
    const issue = (point: VersionObservation, code: VersionIssue['code'], detail: string): void => {
        issues.push({ code, kind: point.kind, chain: point.chain, detail });
    };
    const conflict = (
        point: VersionObservation,
        known: VersionObservation,
        code: VersionConflict['code'],
        detail: string,
    ): void => {
        issue(point, code, detail);
        if (
            !conflicts.some(
                item =>
                    item.code === code &&
                    item.kind === point.kind &&
                    item.chain === point.chain &&
                    item.epoch === point.epoch &&
                    item.known === known.digest &&
                    item.incoming === point.digest,
            )
        )
            conflicts.push({
                code,
                kind: point.kind,
                chain: point.chain,
                epoch: point.epoch,
                position: point.position,
                known: known.digest,
                incoming: point.digest,
                original: point.original,
                observedAt,
            });
        if (conflicts.length > 128) throw new POIError('Observed history capacity reached', { code: 'RESOURCE_LIMIT_EXCEEDED' });
    };
    for (const point of candidates) {
        currentBudget()?.poll();
        valid(point);
        const name = key(point);
        epochs.set(name, (epochs.get(name) ?? new Set<string>()).add(point.epoch));
        const existing = points.get(coordinate(point));
        if (existing !== undefined && existing.digest !== point.digest) {
            conflict(point, existing, 'fork', 'Two authenticated digests at the same coordinate');
            continue;
        }
        const identity = identities.get(name);
        if (identity !== undefined && point.identity !== undefined && identity.identity !== point.identity) {
            conflict(point, identity, 'identity', 'The identity or pinned document keys of an observed chain changed');
            continue;
        }
        if (point.kind === 'live' && point.previous !== undefined) {
            const sibling = children.get(linkKey(point, point.previous));
            if (sibling !== undefined && sibling.digest !== point.digest) {
                conflict(point, sibling, 'link', 'Two authenticated live updates name the same predecessor');
                continue;
            }
        }
        if (existing === undefined) index(point);
    }
    const groups = new Map<string, VersionObservation[]>();
    for (const point of points.values()) {
        if (!epochs.has(key(point))) continue;
        const id = groupKey(point);
        const group = groups.get(id) ?? [];
        group.push(point);
        groups.set(id, group);
    }
    for (const group of groups.values()) {
        group.sort((a, b) => a.position - b.position);
        for (let i = 1; i < group.length; i++) {
            const point = group[i],
                previous = group[i - 1];
            if (point === undefined || previous === undefined || point.kind === 'station') continue;
            if (
                (point.kind === 'price' || point.kind === 'checkpoint') &&
                point.position === previous.position + 1 &&
                point.previous !== previous.digest
            )
                conflict(point, previous, 'link', 'Authenticated adjacent versions contradict their predecessor link');
            if (
                point.kind === 'checkpoint' &&
                point.previous === previous.digest &&
                point.revision !== undefined &&
                previous.revision !== undefined &&
                (point.revision < previous.revision ||
                    (point.revision === previous.revision && !(point.final === true && point.rootDigest === previous.rootDigest)))
            )
                conflict(point, previous, 'link', 'Checkpoint revision does not increase');
        }
    }
    const selected = new Map<string, VersionObservation>();
    for (const point of candidates) {
        const name = key(point),
            old = selected.get(name);
        if (old === undefined || (old.epoch === point.epoch && point.position > old.position)) selected.set(name, point);
    }
    for (const point of selected.values()) {
        if (conflicts.some(item => item.kind === point.kind && item.chain === point.chain))
            issue(point, 'known-fork', 'This chain has an unresolved authenticated contradiction');
        if (mode === 'historical') continue;
        if ((epochs.get(key(point))?.size ?? 0) > 1) {
            issue(point, 'epoch-transition', 'A current selection cannot combine epochs without a verified transition');
            continue;
        }
        const head = before.heads[key(point)];
        const closed = closedEpochs.get(groupKey(point));
        if (point.kind === 'checkpoint' && closed !== undefined && point.position > closed.position) {
            issue(point, 'epoch-transition', 'This epoch was closed by its final checkpoint');
            continue;
        }
        if (head !== undefined && head.epoch !== point.epoch) {
            issue(point, 'epoch-transition', 'An epoch change requires an explicitly verified transition');
            continue;
        }
        const prior = highest.get(groupKey(point));
        if (prior !== undefined && point.position < prior.position) {
            issue(point, 'rollback', `Version ${point.position} is older than locally observed ${prior.position}`);
            continue;
        }
        const anchor = head === undefined ? prior : points.get(coordinate({ ...point, position: head.position }));
        if (head !== undefined && anchor?.digest !== head.digest)
            throw new POIError('Observed history is missing its accepted head');
        if (anchor !== undefined && point.position > anchor.position && point.kind !== 'station') {
            let cursor: VersionObservation | undefined = point;
            const visited = new Set<string>();
            while (cursor.digest !== anchor.digest && !visited.has(cursor.digest)) {
                visited.add(cursor.digest);
                const parent = byDigest.get(linkKey(point, cursor.previous));
                if (
                    parent === undefined ||
                    parent.position >= cursor.position ||
                    (point.kind !== 'live' && parent.position + 1 !== cursor.position)
                ) {
                    cursor = undefined;
                    break;
                }
                cursor = parent;
            }
            if (cursor?.digest !== anchor.digest)
                issue(point, 'continuity-missing', 'Missing authenticated predecessor path to the locally observed head');
        }
    }
    const accepted = issues.length === 0;
    if (accepted && mode === 'current')
        for (const point of selected.values())
            heads[key(point)] = { epoch: point.epoch, position: point.position, digest: point.digest };
    // Rollbacks/gaps may be authenticated observations, but never replace accepted current heads.
    if (points.size > capacity) throw new POIError('Observed history capacity reached', { code: 'RESOURCE_LIMIT_EXCEEDED' });
    const state: ObservedVersions = { ...before, version: 1, points: [...points.values()], heads, conflicts };
    // Historical points and rejected tips are evidence, but only an accepted head measures progress.
    let status: VersionComparison['status'] = 'matches';
    if (!accepted) status = 'rejected';
    else if (mode === 'historical') status = 'historical';
    else {
        for (const [name, point] of selected) {
            const head = before.heads[name];
            if (head === undefined) status = 'first-seen';
            else if (point.position > head.position) {
                status = 'advanced';
                break;
            }
        }
    }
    return { accepted, status, issues, state };
}

/** Metadata projection only: callers must authenticate each original with the normal role/quorum verifiers first. */
export function stationVersionObservation(proof: ChargingStationProof, epoch: string = ''): VersionObservation {
    return {
        kind: 'station',
        chain: 'network',
        epoch,
        position: proof.revision,
        digest: proof.commitId,
        original: prettyJSON(proof.json),
    };
}
export function checkpointVersionObservation(checkpoint: Checkpoint): VersionObservation {
    return {
        kind: 'checkpoint',
        chain: 'network',
        epoch: String(checkpoint.epoch),
        position: checkpoint.sequence,
        revision: checkpoint.revision,
        digest: checkpoint.id,
        final: checkpoint.isFinal,
        rootDigest: checkpoint.commitId,
        ...(checkpoint.previousId === undefined ? {} : { previous: checkpoint.previousId }),
        original: prettyJSON(checkpoint.json),
    };
}
export function priceVersionObservation(statement: PriceStatement): VersionObservation {
    return {
        kind: 'price',
        chain: statement.chain,
        epoch: '',
        position: statement.sequence,
        digest: statement.digestHex(),
        ...(statement.previous === undefined ? {} : { previous: statement.previous }),
        original: prettyJSON(statement.json),
    };
}

export function checkpointRootVersionObservation(checkpoint: Checkpoint): VersionObservation {
    return {
        kind: 'station',
        chain: 'network',
        epoch: checkpoint.epoch === 1 ? '' : String(checkpoint.epoch),
        position: checkpoint.revision,
        digest: checkpoint.commitId,
        original: prettyJSON(checkpoint.json),
    };
}
