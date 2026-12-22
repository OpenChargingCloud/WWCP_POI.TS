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

import { changes, tables, zones } from './timeZoneData.ts';

// The full data includes 2100 through 2499. After that repeat the final Gregorian cycle
// under the same rules. Earlier history is never extrapolated from current rules.
const FUTURE = Date.UTC(2100, 0, 1);
const CYCLE = Date.UTC(2500, 0, 1) - FUTURE;
const decoded = new Map<number, readonly number[]>();

/** Exact IANA region spelling, including aliases, for this release of the database (9.4). */
export function knownTimeZone(name: string): boolean {
    return Object.hasOwn(zones, name);
}

function table(index: number): readonly number[] {
    const cached = decoded.get(index);
    if (cached !== undefined) return cached;
    const packed = tables[index];
    if (packed?.[0] === undefined) throw new Error('Missing time zone data');
    const result = [packed[0]];
    let at = 0;
    for (const id of packed.slice(1)) {
        const change = changes[id];
        if (change === undefined) throw new Error('Missing time zone transition');
        at += change[0] * 1000;
        result.push(at, change[1]);
    }
    decoded.set(index, result);
    return result;
}

/** Find the last transition at or before the instant. Preserve historical offsets to the second. */
export function offsetFor(name: string): (ms: number) => number {
    const indices = zones[name];
    if (!knownTimeZone(name) || indices === undefined) throw new RangeError('Unknown time zone ' + name);
    const history = table(indices[0]),
        future = table(indices[1]);
    return ms => {
        const data = ms < FUTURE ? history : future;
        const instant = ms < FUTURE ? ms : FUTURE + ((ms - FUTURE) % CYCLE);
        let low = 0,
            high = (data.length - 1) / 2;
        while (low < high) {
            const mid = Math.floor((low + high) / 2);
            if ((data[2 * mid + 1] as number) <= instant) low = mid + 1;
            else high = mid;
        }
        return (data[2 * low] as number) / 60;
    };
}

/**
 * The error of the given time zone of a charging pool or a charging pool template (`POITimeZones.Known`), if it is none it
 * may have or the pinned database does not know it.
 */
export const unknownTimeZone = (name: string, of: string): string | undefined =>
    knownTimeZone(name)
        ? undefined
        : `The time zone '${name}' of ${of} is no time zone of a region of the IANA time zone database this reader knows!`;
