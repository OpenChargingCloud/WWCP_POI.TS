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

import { hash } from '../crypto/hash.ts';
import { toHex } from '../encoding/text.ts';
import { POIError } from '../errors.ts';
import { canonicalJSON } from '../json/canonical.ts';
import { parseJSONObject, wellFormed } from '../json/parse.ts';
import { fromJavaScript } from '../json/value.ts';
import { currentBudget } from '../verificationBudget.ts';
import { compareObservedVersions, type ObservedVersions } from './observedVersions.ts';

export interface ObservationArchive {
    readonly manifest: string;
    readonly sha256: string;
    readonly originals: ReadonlyMap<string, string>;
}

function checksum(text: string): string {
    if (wellFormed(text) !== text) throw new POIError('Malformed observation text');
    const bytes = new TextEncoder().encode(text);
    currentBudget()?.ensure('maxDocumentBytes', bytes.length);
    return toHex(hash('sha256', bytes));
}

function validate(state: ObservedVersions): void {
    compareObservedVersions(state, [], 'historical', 0);
    const heads = new Set(Object.keys(state.heads));
    for (const point of state.points) {
        const name = JSON.stringify([point.kind, point.chain]);
        const head = state.heads[name];
        if (head?.epoch === point.epoch && head.digest === point.digest && head.position === point.position) heads.delete(name);
    }
    if (heads.size !== 0 || (state.transitions ?? []).some((transition, index) => transition.sequence !== index))
        throw new POIError('Missing accepted head or transition in observation history');
}

/** Split originals out of a local journal without removing any negative constraints. */
export function compactObservedVersions(state: ObservedVersions, scope: string): ObservationArchive {
    if (!scope.length || scope.length > 2048) throw new POIError('Missing or oversized observation scope');
    validate(state);
    const originals = new Map<string, string>();
    const refs = new Map<string, string>();
    function store<T extends { readonly original: string }>(item: T): T {
        if (!item.original.length || item.original.length > 4 * 1024 * 1024) throw new POIError('Invalid observation original');
        const id = refs.get(item.original) ?? checksum(item.original);
        refs.set(item.original, id);
        originals.set(id, item.original);
        return { ...item, original: id };
    }
    const manifest = canonicalJSON(
        fromJavaScript({
            format: 'wwcp-poi-observations/1',
            scope,
            history: {
                ...state,
                points: state.points.map(store),
                conflicts: state.conflicts.map(store),
                transitions: state.transitions?.map(store),
            },
        }),
    );
    return { manifest, sha256: checksum(manifest), originals };
}

/** The pin must be the latest independently protected local value for this scope. */
export function restoreObservedVersions(
    manifest: string,
    scope: string,
    expectedSha256: string,
    read: (sha256: string) => string | undefined,
): ObservedVersions {
    if (checksum(manifest) !== expectedSha256) throw new POIError('Observation manifest checksum mismatch');
    const document = parseJSONObject(manifest);
    if (document['format'] !== 'wwcp-poi-observations/1' || document['scope'] !== scope || !scope.length)
        throw new POIError('Unexpected observation format or scope');
    // Only the pinned local writer can supply this schema. A remote manifest cannot grant trust.
    const history = document['history'] as unknown as ObservedVersions;
    if (
        !Array.isArray(history.points) ||
        !Array.isArray(history.conflicts) ||
        history.points.length > 65_536 ||
        history.conflicts.length > 128 ||
        (history.transitions?.length ?? 0) > 32
    )
        throw new POIError('Invalid observation manifest');
    const originals = new Map<string, string>();
    function load<T extends { readonly original: string }>(item: T): T {
        const id = item.original;
        let original = originals.get(id);
        if (original === undefined) {
            if (!/^[0-9a-f]{64}$/u.test(id)) throw new POIError('Invalid observation reference');
            original = read(id);
            if (original === undefined || original.length > 4 * 1024 * 1024 || checksum(original) !== id)
                throw new POIError('Missing or corrupt observation original');
            originals.set(id, original);
        }
        return { ...item, original };
    }
    const state: ObservedVersions = {
        ...history,
        points: history.points.map(load),
        conflicts: history.conflicts.map(load),
        ...(history.transitions === undefined ? {} : { transitions: history.transitions.map(load) }),
    };
    validate(state);
    return state;
}
