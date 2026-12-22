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

import { POIError } from '../../errors.ts';
import type { JSONObject } from '../../json/value.ts';
import { invalidParty } from '../../network/reading.ts';
import { type RoamingNetwork, invalidRoamingNetworkOperator } from '../../network/roamingNetwork.ts';
import type { Change } from '../changeSet.ts';
import { NETWORK_ARRAYS, PARTY_CHILD_TYPES, ENERGY_METER_CHILD_TYPES, INFRASTRUCTURE_TYPES } from './catalog.ts';
import { applyEnergyMeterChildChange, applyEmbeddedChange } from './embedded.ts';
import { embeddedTypeOf } from './entities.ts';
import { applyInfrastructureChange } from './infrastructure.ts';
import { applyNetworkChange, applyOperatorChange, applyNetworkArrayChange, applyPartyChildChange } from './parties.ts';
import type { HeldChecks, Changed } from './properties.ts';

/**
 * Applies the given change, reads the party it changed again, and checks its new values as the content holds them, as
 * WWCP_POI3 does (`TryParseWithinChangeSet`, then `TryHeldAsGiven`).
 */
export function applyOne(before: RoamingNetwork, content: JSONObject, change: Change, index: number, createdAt: string): void {
    const heldChecks: HeldChecks = [];

    let changed: Changed | undefined;

    if (change.entityType === 'RoamingNetwork' && change.entityId === before.id)
        applyNetworkChange(heldChecks, content, change, index, createdAt);
    else if (change.entityType === 'RoamingNetworkOperator')
        changed = applyOperatorChange(heldChecks, content, change, index, createdAt);
    else if (NETWORK_ARRAYS[change.entityType] !== undefined)
        changed = applyNetworkArrayChange(heldChecks, content, change, index, createdAt);
    else if (PARTY_CHILD_TYPES[change.entityType] !== undefined)
        changed = applyPartyChildChange(heldChecks, content, change, index, createdAt);
    else if (ENERGY_METER_CHILD_TYPES[change.entityType] !== undefined)
        changed = applyEnergyMeterChildChange(heldChecks, content, change, index, createdAt);
    else {
        const embedded = embeddedTypeOf(content, change);
        if (embedded !== undefined) changed = applyEmbeddedChange(heldChecks, content, change, index, createdAt, embedded);
        else if (INFRASTRUCTURE_TYPES.has(change.entityType))
            changed = applyInfrastructureChange(heldChecks, content, change, index, createdAt);
        else
            throw new POIError(
                `Change ${index}: changes of ${change.entityType} '${change.entityId}' are not supported by this library yet!`,
            );
    }

    // The party it changed, read again right after it, as WWCP_POI3 reads it (`TryApplyRegistryChange`,
    // `TryApplyInfrastructureChange`, …): refused in the words of the change, also where a later change would make it
    // valid again; the groups and offers of a charging station operator after the last change, as below.
    const invalid =
        changed === undefined
            ? undefined
            : changed.type === 'RoamingNetworkOperator'
              ? invalidRoamingNetworkOperator(changed.json, before.id)
              : invalidParty(changed.type, changed.json);

    if (invalid !== undefined) throw new POIError(`Change ${index}: ${invalid}`);

    // What is signed is what is held: its new values as the party read again writes them.
    for (const check of heldChecks) check();
}
