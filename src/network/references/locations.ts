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

import { type JSONObject, get, isObject, asText } from '../../json/value.ts';
import { poolId, poolTemplateId, idOf, freeId, type Id, operatorId, stationId, idsOf, stationTemplateId } from '../poiJSON.ts';
import { type Named, objectsAt, keyOf, sortedAt, textOf, entityOf, ordered } from './collections.ts';
import { poolsOf, stationsOf } from './effective.ts';
import { indexes, type Network } from './scope.ts';

/** `UnknownGridConnectionPoint`: the grid connection points charging pools and their templates name. */
export function unknownGridConnectionPoint(network: Network, named: Named): string | undefined {
    const points = new Set(
        named.gridOperators.flatMap(gridOperator => objectsAt(gridOperator, 'gridConnectionPoints').map(point => keyOf(point))),
    );

    for (const [property, parser, what] of [
        ['chargingPools', poolId, 'charging pool'],
        ['chargingPoolTemplates', poolTemplateId, 'charging pool template'],
    ] as const)
        for (const operator of network.operators)
            for (const entity of sortedAt(operator, property, parser)) {
                const point = idOf(entity, freeId, 'gridConnectionPointId');
                if (point !== undefined && !points.has(point.key))
                    return `The grid connection point '${point.text}' of the ${what} '${textOf(entity, parser)}' is unknown in the roaming network!`;
            }

    return undefined;
}

/** Whether the given operators have the given charging station, at the operator its identification names. */
function hasStation(operators: readonly JSONObject[], station: Id): boolean {
    const operator = entityOf(operators, station.text.slice(0, 6), operatorId);
    return operator !== undefined && stationKeysOf(operator).has(station.key);
}

/** The keys of the charging stations of the pools of an operator, once while it is checked. */
function stationKeysOf(operator: JSONObject): ReadonlySet<string> {
    let keys = indexes().stationKeys.get(operator);

    if (keys === undefined) {
        keys = new Set(
            poolsOf(operator).flatMap(pool => objectsAt(pool, 'chargingStations').map(item => keyOf(item, stationId))),
        );
        indexes().stationKeys.set(operator, keys);
    }

    return keys;
}

/** `UnknownChargingStation`: the charging stations of parking garages, spaces, space templates and sensors. */
export function unknownChargingStation(network: Network, named: Named): string | undefined {
    const kinds = [
        ['parkingGarages', 'parking garage'],
        ['parkingSpaces', 'parking space'],
        ['parkingSpaceTemplates', 'parking space template'],
        ['parkingSensors', 'parking sensor'],
    ] as const;

    for (const parkingOperator of network.parkingOperators)
        for (const [property, kind] of kinds)
            for (const owner of sortedAt(parkingOperator, property, freeId))
                for (const station of ordered(idsOf(get(owner, 'chargingStationIds'), stationId)))
                    if (!hasStation(named.operators, station))
                        return `The charging station '${station.text}' of the ${kind} '${textOf(owner)}' is unknown in the roaming network!`;

    for (const operator of network.operators)
        for (const space of sortedAt(operator, 'parkingSpaces', freeId))
            for (const station of ordered(idsOf(get(space, 'chargingStationIds'), stationId)))
                if (!hasStation(named.operators, station))
                    return `The charging station '${station.text}' of the parking space '${textOf(space)}' is unknown in the roaming network!`;

    return undefined;
}

/** `UnknownParkingSpace`: the parking spaces charging station templates and charging stations name. */
export function unknownParkingSpace(network: Network, named: Named): string | undefined {
    const spaces = new Set(
        [...named.parkingOperators, ...network.operators].flatMap(party =>
            objectsAt(party, 'parkingSpaces').map(space => keyOf(space)),
        ),
    );

    for (const operator of network.operators)
        for (const template of sortedAt(operator, 'chargingStationTemplates', stationTemplateId))
            for (const space of ordered(idsOf(get(template, 'parkingSpaceIds'), freeId)))
                if (!spaces.has(space.key))
                    return `The parking space '${space.text}' of the charging station template '${textOf(template, stationTemplateId)}' is unknown in the roaming network!`;

    for (const operator of network.operators)
        for (const pool of poolsOf(operator))
            for (const station of stationsOf(pool))
                for (const space of ordered(idsOf(get(station, 'parkingSpaceIds'), freeId)))
                    if (!spaces.has(space.key))
                        return `The parking space '${space.text}' of the charging station '${textOf(station, stationId)}' is unknown in the roaming network!`;

    return undefined;
}

/** `UnknownMaintainer`: the maintainers of grid connection points, a charging station operator or a parking operator. */
export function unknownMaintainer(network: Network, named: Named): string | undefined {
    for (const gridOperator of network.gridOperators)
        for (const point of sortedAt(gridOperator, 'gridConnectionPoints', freeId)) {
            const by = get(point, 'maintainedBy');

            if (!isObject(by)) continue;

            const type = asText(by['entityType']);
            const entityId = asText(by['entityId']);
            const known =
                type === 'ChargingStationOperator'
                    ? entityOf(named.operators, operatorId(entityId)?.key, operatorId) !== undefined
                    : type === 'ParkingOperator'
                      ? entityOf(named.parkingOperators, freeId(entityId)?.key) !== undefined
                      : false;

            if (!known)
                return `The maintainer of the grid connection point '${textOf(point)}', the ${type} '${entityId}', is unknown in the roaming network!`;
        }

    return undefined;
}
