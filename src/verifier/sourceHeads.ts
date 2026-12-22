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

import { POIError } from '../errors.ts';
import {
    compareObservedVersions,
    type ObservedVersions,
    type VersionIssue,
    type VersionObservation,
} from './observedVersions.ts';

/** Locally authenticated observations for one target. Absent prices mean the second request failed. */
export interface SourceHeads {
    readonly source: string;
    readonly station: VersionObservation;
    readonly prices?: readonly VersionObservation[];
    readonly predecessors?: readonly VersionObservation[];
}

export interface SourceComparison {
    readonly status: 'agreed' | 'insufficient' | 'divergent' | 'rejected';
    readonly supporting: readonly string[];
    readonly issues: readonly VersionIssue[];
    readonly state: ObservedVersions;
}

/** Never splice a new station and new prices from different endpoints into a synthetic answer. */
export function compareSourceHeads(
    before: ObservedVersions,
    sources: readonly SourceHeads[],
    at: number,
    minimumSources = 2,
): SourceComparison {
    if (!Number.isSafeInteger(minimumSources) || minimumSources < 1)
        throw new POIError('Invalid minimum source count', { code: 'INVALID_POLICY' });
    const candidates: VersionObservation[] = [];
    const latest = new Map<string, VersionObservation>();
    const responses = new Map<string, Map<string, VersionObservation>>();
    const names = new Set<string>();
    for (const { source, station, prices, predecessors } of sources) {
        if (!source || names.has(source) || station.kind !== 'station' || station.chain !== 'network')
            throw new POIError('Duplicate source or unexpected station observation');
        names.add(source);
        const heads = new Map<string, VersionObservation>();
        for (const point of [station, ...(prices ?? [])]) {
            const id = JSON.stringify([point.kind, point.chain]);
            if (heads.has(id) || (point !== station && point.kind !== 'price')) throw new POIError('Invalid source head');
            heads.set(id, point);
            candidates.push(point);
            if ((latest.get(id)?.position ?? -1) < point.position) latest.set(id, point);
        }
        for (const point of predecessors ?? []) {
            const head = heads.get(JSON.stringify(['price', point.chain]));
            if (point.kind !== 'price' || head === undefined || head.position <= point.position)
                throw new POIError('Invalid price predecessor');
            candidates.push(point);
        }
        if (prices !== undefined) responses.set(source, heads);
    }
    const result = compareObservedVersions(before, candidates, 'current', at);
    const supporting: string[] = [];
    if (result.accepted) {
        for (const [source, heads] of responses) {
            if (heads.size === latest.size && [...latest].every(([id, point]) => heads.get(id)?.digest === point.digest))
                supporting.push(source);
        }
    }
    const status = !result.accepted
        ? 'rejected'
        : supporting.length >= minimumSources
          ? 'agreed'
          : responses.size >= minimumSources
            ? 'divergent'
            : 'insufficient';
    return {
        status,
        supporting,
        issues: result.issues,
        state: status === 'agreed' ? result.state : { ...result.state, heads: before.heads },
    };
}
