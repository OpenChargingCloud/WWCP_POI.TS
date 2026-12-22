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

import type { JSONObject } from '../../json/value.ts';
import type { TimeZone } from '../offers.ts';
import type { Id } from '../poiJSON.ts';

/** Content and inherited values can change between checks. Only nested calls may reuse these indexes. */
class ReferenceIndexes {
    readonly templates = new WeakMap<JSONObject, Map<string, Map<string, JSONObject>>>();
    readonly effectiveStations = new WeakMap<JSONObject, readonly EffectiveStation[]>();
    readonly members = new WeakMap<JSONObject, Members>();
    readonly sorted = new WeakMap<JSONObject, Map<(text: string) => Id | undefined, Map<string, readonly JSONObject[]>>>();
    readonly meters = new WeakMap<JSONObject, readonly JSONObject[]>();
    readonly allMeters = new WeakMap<Network, readonly { meter: JSONObject; owner: JSONObject }[]>();
    readonly effectiveMeters = new WeakMap<Network, readonly JSONObject[]>();
    readonly effectiveMeter = new WeakMap<JSONObject, Map<JSONObject, JSONObject>>();
    readonly stationKeys = new WeakMap<JSONObject, ReadonlySet<string>>();
}

let active: ReferenceIndexes | undefined;

export function indexes(): ReferenceIndexes {
    if (active === undefined) throw new Error('Reference lookup outside whileChecking');
    return active;
}

/** Release all indexes when the outermost synchronous check returns or throws. */
export function whileChecking<T>(check: () => T): T {
    if (active !== undefined) return check();
    active = new ReferenceIndexes();
    try {
        return check();
    } finally {
        active = undefined;
    }
}

/** A charging station of an operator as at runtime, with its effective EVSEs (`EffectiveChargingStations`). */
export interface EffectiveStation {
    readonly station: JSONObject;
    readonly id: string;
    readonly evses: readonly JSONObject[];
    /** Its energy meters and those of its EVSEs, effective. */
    readonly meters: readonly JSONObject[];
    /** Whether WWCP_POI3 makes it again with what its templates or its EVSEs give it. */
    readonly rebuilt: boolean;
    readonly with: string;
}

// ---------------------------------------------------------------------------------------------------------------------------
// Charging tariff offers that must not overlap (ChargingStationOperator.Offers.cs, RoamingNetwork.Offers.cs)

/** The EVSEs, charging stations, charging pools and groups of an operator by their keys, and the time zones of its EVSEs. */
export interface Members {
    /** Its EVSEs, of its pools, stations and EVSEs ordinally, with their texts (`EVSEs`). */
    readonly evses: ReadonlyMap<string, string>;
    readonly stations: ReadonlyMap<string, JSONObject>;
    readonly pools: ReadonlyMap<string, JSONObject>;
    readonly evseGroups: ReadonlyMap<string, JSONObject>;
    readonly stationGroups: ReadonlyMap<string, JSONObject>;
    readonly poolGroups: ReadonlyMap<string, JSONObject>;
    /** The time zones of the EVSEs whose charging pool, with what its templates give it, names one (`TimeZoneOf`). */
    readonly timeZones: ReadonlyMap<string, TimeZone>;
}

// ---------------------------------------------------------------------------------------------------------------------------
// The constructor of the roaming network (RoamingNetwork.cs)

/** The parties of a roaming network, each list in the ordinal order of their identifications. */
export interface Network {
    readonly operators: readonly JSONObject[];
    readonly manufacturers: readonly JSONObject[];
    readonly providers: readonly JSONObject[];
    readonly gridOperators: readonly JSONObject[];
    readonly parkingOperators: readonly JSONObject[];
    readonly softwareManufacturers: readonly JSONObject[];
    readonly bodies: readonly JSONObject[];
    readonly laboratories: readonly JSONObject[];
    readonly meterManufacturers: readonly JSONObject[];
}
