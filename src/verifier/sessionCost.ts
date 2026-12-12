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
import { NetDecimal, roundToNearest } from '../evTaler/amounts.ts';
import { Decimal } from '../json/decimal.ts';
import { get, isArray, isObject, type JSONObject, type JSONValue } from '../json/value.ts';
import { appliesAt, offerOf, timeZoneNamed, UTC, type Offer, type TimeZone } from '../network/offers.ts';
import { hourMin } from '../network/poiValues.ts';
import { chargingTariff, chargingTariffOffer, tariffElement } from '../network/reading.ts';
import { knownTimeZone } from '../network/timeZones.ts';
import { trimmed } from '../network/versionTexts.ts';


/** Identifier of the deterministic tariff calculation profile (SPECIFICATION.md, section 14.8). */
export const TARIFF_CALCULATION_PROFILE = 'wwcp-poi-tariff-calculation/v1';

export type ChargingSessionPeriodMode = 'charging' | 'parking' | 'reservation' | 'reservationExpires';

export type ChargingDimensionType = 'ENERGY' | 'FLAT' | 'MAX_CURRENT' | 'MIN_CURRENT' | 'PARKING_TIME' | 'TIME';

export interface ChargingSessionPeriodInput {
    readonly startTimestamp:  string;
    readonly endTimestamp:    string;
    readonly energyKWh?:      number | Decimal | NetDecimal;
    readonly mode?:           ChargingSessionPeriodMode;
    readonly powerW?:         number | Decimal | NetDecimal;
    readonly currentA?:       number | Decimal | NetDecimal;
}

export interface ChargingSessionCostLine {
    readonly source:          'tariff' | 'offer';
    readonly elementIndex:    number;
    readonly dimension:       ChargingDimensionType;
    readonly rawQuantity:     NetDecimal;
    readonly billedQuantity:  NetDecimal;
    readonly stepSize:        NetDecimal | undefined;
    readonly unitPrice:       NetDecimal;
    readonly vatPercent:      NetDecimal | undefined;
    readonly netAmount:       NetDecimal;
    readonly grossAmount:     NetDecimal | undefined;
}

export interface ChargingSessionCost {
    readonly currency:                    string;
    readonly totalEnergyKWh:              NetDecimal;
    readonly chargingDurationSeconds:     NetDecimal;
    readonly parkingDurationSeconds:      NetDecimal;
    readonly reservationDurationSeconds:  NetDecimal;
    readonly subtotalExcludingVAT:        NetDecimal;
    readonly subtotalIncludingVAT:        NetDecimal | undefined;
    readonly minPriceApplied:             boolean;
    readonly maxPriceApplied:             boolean;
    readonly totalExcludingVAT:           NetDecimal;
    readonly totalIncludingVAT:           NetDecimal | undefined;
    readonly totalVAT:                    NetDecimal | undefined;
    readonly lines:                       readonly ChargingSessionCostLine[];
}

export interface CalculateChargingSessionCostOptions {
    readonly periods:                  readonly ChargingSessionPeriodInput[];
    readonly tariff?:                  JSONObject;
    readonly priceStatementElements?:  readonly JSONObject[];
    readonly offer?:                   JSONObject;
    readonly timeZone?:                string;
}


const MAX_PERIODS      = 1024;
const MINUTE_MS        = 60_000;
const DAY_MS           = 24 * 60 * MINUTE_MS;
const MINUTES_PER_DAY  = 1440;
const MINUTES_PER_WEEK = 7 * MINUTES_PER_DAY;
const TICKS_PER_MS     = 10_000n;
const TICKS_PER_SECOND = 10_000_000n;
const MAX_PERIOD_TICKS = 366n * 86_400n * TICKS_PER_SECOND;

const HUNDRED          = NetDecimal.of(100);
const THOUSAND         = NetDecimal.of(1000);
const HOUR_SECONDS     = NetDecimal.of(3600);

const WEEKDAYS_LOWER   = [ 'monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday', 'sunday' ];
const WEEKDAYS_UPPER   = [ 'SUNDAY', 'MONDAY', 'TUESDAY', 'WEDNESDAY', 'THURSDAY', 'FRIDAY', 'SATURDAY' ];
const MODES            = new Set<string>([ 'charging', 'parking', 'reservation', 'reservationExpires' ]);
const REQUEST_KEYS     = new Set<string>([ 'periods', 'tariff', 'priceStatementElements', 'offer', 'timeZone' ]);
const PERIOD_KEYS      = new Set<string>([ 'startTimestamp', 'endTimestamp', 'energyKWh', 'mode', 'powerW', 'currentA' ]);


interface ParsedPeriod {
    readonly startTicks:  bigint;
    readonly endTicks:    bigint;
    readonly energyKWh:   NetDecimal;
    readonly mode:        ChargingSessionPeriodMode;
    readonly powerW:      NetDecimal | undefined;
    readonly currentA:    NetDecimal | undefined;
}

interface ParsedPriceComponent {
    readonly type:      ChargingDimensionType;
    readonly price:     NetDecimal;
    readonly vat:       NetDecimal | undefined;
    readonly stepSize:  NetDecimal | undefined;
}

interface ParsedRestrictions {
    readonly startTimeMinutes:  number | undefined;
    readonly endTimeMinutes:    number | undefined;
    readonly startDate:         string | undefined;
    readonly endDate:           string | undefined;
    readonly minEnergy:         NetDecimal | undefined;
    readonly maxEnergy:         NetDecimal | undefined;
    readonly minCurrent:        NetDecimal | undefined;
    readonly maxCurrent:        NetDecimal | undefined;
    readonly minPower:          NetDecimal | undefined;
    readonly maxPower:          NetDecimal | undefined;
    readonly minDuration:       NetDecimal | undefined;
    readonly maxDuration:       NetDecimal | undefined;
    readonly minDurationTicks:  bigint | undefined;
    readonly maxDurationTicks:  bigint | undefined;
    readonly daysOfWeek:        ReadonlySet<number>;
    readonly reservation:       'RESERVATION' | 'RESERVATION_EXPIRES' | undefined;
}

interface ParsedElement {
    readonly priceComponents:  readonly ParsedPriceComponent[];
    readonly restrictions:     ParsedRestrictions | undefined;
}

interface ParsedPriceLimit {
    readonly excludingVAT:  NetDecimal;
    readonly includingVAT:  NetDecimal | undefined;
}

interface SelectedComponent {
    readonly source:        'tariff' | 'offer';
    readonly elementIndex:  number;
    readonly component:     ParsedPriceComponent;
    readonly key:           string;
}

interface CellSelection {
    readonly flat:        SelectedComponent | undefined;
    readonly energy:      SelectedComponent | undefined;
    readonly time:        SelectedComponent | undefined;
    readonly parking:     SelectedComponent | undefined;
    readonly maxCurrent:  SelectedComponent | undefined;
    readonly minCurrent:  SelectedComponent | undefined;
}

interface BucketAccumulator {
    readonly source:        'tariff' | 'offer';
    readonly elementIndex:  number;
    readonly component:     ParsedPriceComponent;
    readonly order:         number;
    rawQuantity:            NetDecimal;
    hasSample:              boolean;
}


const STRICT_TS = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})\.(\d{3})Z$/u;

function parseStrictTimestampTicks(value: unknown, propertyName: string): bigint {

    if (typeof value !== 'string')
        throw new POIError(`The '${propertyName}' must be a UTC millisecond timestamp ('yyyy-MM-ddTHH:mm:ss.fffZ')!`);

    const match = STRICT_TS.exec(value);

    if (match === null)
        throw new POIError(`The '${propertyName}' must be a UTC millisecond timestamp ('yyyy-MM-ddTHH:mm:ss.fffZ')!`);

    const year   = Number(match[1]);
    const month  = Number(match[2]);
    const day    = Number(match[3]);
    const hour   = Number(match[4]);
    const minute = Number(match[5]);
    const second = Number(match[6]);
    const ms     = Number(match[7]);

    const date = new Date(0);
    date.setUTCFullYear(year, month - 1, day);
    date.setUTCHours(hour, minute, second, ms);

    if (year < 1 || date.getUTCFullYear() !== year || date.getUTCMonth() !== month - 1 || date.getUTCDate() !== day ||
        hour > 23 || minute > 59 || second > 59)
        throw new POIError(`The '${propertyName}' must be a UTC millisecond timestamp ('yyyy-MM-ddTHH:mm:ss.fffZ')!`);

    return BigInt(date.getTime()) * TICKS_PER_MS;

}

function toNetDecimal(value: unknown, propertyName: string): NetDecimal {
    if (value instanceof NetDecimal)
        return value;
    if (typeof value === 'number') {
        if (!Number.isSafeInteger(value))
            throw new POIError(`The '${propertyName}' (${value}) is no safe integer: give it as a Decimal or NetDecimal!`);
        return NetDecimal.of(value);
    }
    if (value instanceof Decimal) {
        try { return NetDecimal.of(value); }
        catch { throw new POIError(`The '${propertyName}' exceeds Decimal range!`); }
    }
    throw new POIError(`The '${propertyName}' must be a number!`);
}

function itemAt<T>(items: readonly T[], index: number): T {
    const item = items[index];
    if (item === undefined)
        throw new RangeError(`Index ${index} out of range!`);
    return item;
}

function optionalDecimalFromJSON(json: JSONObject, key: string): NetDecimal | undefined {
    const val = get(json, key);
    return val === undefined ? undefined : toNetDecimal(val, key);
}

function secondsToTicks(seconds: NetDecimal | undefined): bigint | undefined {
    if (seconds === undefined)
        return undefined;
    if (seconds.scale > 7)
        throw new POIError(`Duration restriction '${seconds.toString()}' has sub-100ns precision or exceeds supported range!`);
    const ticks = seconds.mantissa * (10n ** BigInt(7 - seconds.scale));
    const max   = (1n << 62n) - 1n;
    if (ticks > max || ticks < -max)
        throw new POIError(`Duration restriction '${seconds.toString()}' has sub-100ns precision or exceeds supported range!`);
    return ticks;
}

function parsePriceLimit(value: JSONValue | undefined): ParsedPriceLimit | undefined {
    if (!isObject(value))
        return undefined;
    const excluding = toNetDecimal(get(value, 'excludingVAT'), 'excludingVAT');
    const including = optionalDecimalFromJSON(value, 'includingVAT');
    return { excludingVAT: excluding, includingVAT: including };
}

function parseMinutesHHMM(value: JSONValue | undefined): number | undefined {
    if (typeof value !== 'string')
        return undefined;
    const parsed = hourMin(value);
    return parsed === undefined ? undefined : parsed[0] * 60 + parsed[1];
}

function parseElementModel(elemJSON: JSONObject): ParsedElement {

    const compsJSON = get(elemJSON, 'priceComponents') as JSONValue[];
    const comps: ParsedPriceComponent[] = compsJSON.map(item => {
        const obj = item as JSONObject;
        return {
            type:     get(obj, 'type') as ChargingDimensionType,
            price:    toNetDecimal(get(obj, 'price'), 'price'),
            vat:      optionalDecimalFromJSON(obj, 'vat'),
            stepSize: optionalDecimalFromJSON(obj, 'stepSize'),
        };
    });

    const rObj = get(elemJSON, 'restrictions');

    if (!isObject(rObj))
        return { priceComponents: comps, restrictions: undefined };

    const minDuration = optionalDecimalFromJSON(rObj, 'minDuration');
    const maxDuration = optionalDecimalFromJSON(rObj, 'maxDuration');
    const daysArr     = get(rObj, 'daysOfWeek');
    const daysSet     = new Set<number>();

    if (isArray(daysArr))
        for (const d of daysArr)
            if (typeof d === 'string')
                daysSet.add(WEEKDAYS_UPPER.indexOf(d));

    const reservationVal = get(rObj, 'reservation');

    return {
        priceComponents: comps,
        restrictions: {
            startTimeMinutes: parseMinutesHHMM(get(rObj, 'startTime')),
            endTimeMinutes:   parseMinutesHHMM(get(rObj, 'endTime')),
            startDate:        typeof get(rObj, 'startDate') === 'string' ? get(rObj, 'startDate') as string : undefined,
            endDate:          typeof get(rObj, 'endDate')   === 'string' ? get(rObj, 'endDate')   as string : undefined,
            minEnergy:        optionalDecimalFromJSON(rObj, 'minEnergy'),
            maxEnergy:        optionalDecimalFromJSON(rObj, 'maxEnergy'),
            minCurrent:       optionalDecimalFromJSON(rObj, 'minCurrent'),
            maxCurrent:       optionalDecimalFromJSON(rObj, 'maxCurrent'),
            minPower:         optionalDecimalFromJSON(rObj, 'minPower'),
            maxPower:         optionalDecimalFromJSON(rObj, 'maxPower'),
            minDuration,
            maxDuration,
            minDurationTicks: secondsToTicks(minDuration),
            maxDurationTicks: secondsToTicks(maxDuration),
            daysOfWeek:       daysSet,
            reservation:      reservationVal === 'RESERVATION' || reservationVal === 'RESERVATION_EXPIRES' ? reservationVal : undefined,
        },
    };

}

function msFloorOfTicks(ticks: bigint): number {
    return Number(ticks >= 0n ? ticks / TICKS_PER_MS : -((-ticks + TICKS_PER_MS - 1n) / TICKS_PER_MS));
}

function addOffsetTransitionCuts(startTicks: bigint, endTicks: bigint, zone: TimeZone, addCut: (ticks: bigint) => void): void {

    if (zone === UTC || endTicks <= startTicks)
        return;

    const startSec = Number(startTicks >= 0n ? startTicks / TICKS_PER_SECOND : -((-startTicks + TICKS_PER_SECOND - 1n) / TICKS_PER_SECOND));
    const endSec   = Number(endTicks   >= 0n ? (endTicks + TICKS_PER_SECOND - 1n) / TICKS_PER_SECOND : -( (-endTicks) / TICKS_PER_SECOND));
    const stepSec  = 900;

    let prevSec    = startSec;
    let prevOffset = zone.offsetAt(prevSec * 1000);

    for (let curSec = prevSec + stepSec; ; curSec += stepSec) {
        if (curSec > endSec)
            curSec = endSec;

        const curOffset = zone.offsetAt(curSec * 1000);

        if (curOffset !== prevOffset) {
            let lo = prevSec;
            let hi = curSec;
            while (hi - lo > 1) {
                const mid = lo + Math.floor((hi - lo) / 2);
                if (zone.offsetAt(mid * 1000) === prevOffset)
                    lo = mid;
                else
                    hi = mid;
            }
            addCut(BigInt(hi) * TICKS_PER_SECOND);
        }

        if (curSec >= endSec)
            break;

        prevSec    = curSec;
        prevOffset = curOffset;
    }

}

function localDayStartMs(zone: TimeZone, utcMs: number): number {
    return Math.floor((utcMs + zone.offsetAt(utcMs) * MINUTE_MS) / DAY_MS) * DAY_MS;
}

function addLocalWallClockCuts(localMs: number, zone: TimeZone, addCut: (ticks: bigint) => void): void {

    if (zone === UTC) {
        addCut(BigInt(localMs) * TICKS_PER_MS);
        return;
    }

    const candidates = [ ...new Set([ zone.offsetAt(localMs - DAY_MS), zone.offsetAt(localMs + DAY_MS) ]) ];
    const valid      = candidates.filter(offset => zone.offsetAt(localMs - offset * MINUTE_MS) === offset);

    if (valid.length > 0) {
        for (const offset of valid)
            addCut(BigInt(localMs - offset * MINUTE_MS) * TICKS_PER_MS);
        return;
    }

    // Skipped local time during spring-forward jump: step forward minute by minute to the jump instant.
    let probe = localMs;
    for (;;) {
        const probeValid = [ ...new Set([ zone.offsetAt(probe - DAY_MS), zone.offsetAt(probe + DAY_MS) ]) ]
                               .filter(offset => zone.offsetAt(probe - offset * MINUTE_MS) === offset);
        if (probeValid.length > 0) {
            addCut(BigInt(probe - Math.min(...probeValid) * MINUTE_MS) * TICKS_PER_MS);
            return;
        }
        probe += MINUTE_MS;
    }

}

function regularWeekOfOpeningTimes(openingTimes: JSONObject): Uint8Array {

    const week    = new Uint8Array(MINUTES_PER_WEEK);
    const regular = get(openingTimes, 'regularOpenings');

    for (const opening of isArray(regular) ? regular : []) {
        if (!isObject(opening))
            continue;
        for (const [ weekday, periods ] of Object.entries(opening)) {
            const day = WEEKDAYS_LOWER.indexOf(weekday);
            for (const period of isArray(periods) ? periods : []) {
                const from = isObject(period) && typeof period['begin'] === 'string' ? hourMin(period['begin']) : undefined;
                const to   = isObject(period) && typeof period['end']   === 'string' ? hourMin(period['end'])   : undefined;
                if (day < 0 || from === undefined || to === undefined)
                    continue;
                const begin = day * MINUTES_PER_DAY + from[0] * 60 + from[1];
                let   end   = day * MINUTES_PER_DAY + to[0]   * 60 + to[1];
                if (end <= begin)
                    end += MINUTES_PER_DAY;
                for (let m = begin; m < end; m++)
                    week[m % MINUTES_PER_WEEK] = 1;
            }
        }
    }

    return week;

}

function formatDateYYYYMMDD(utcDate: Date): string {
    const y = String(utcDate.getUTCFullYear()).padStart(4, '0');
    const m = String(utcDate.getUTCMonth() + 1).padStart(2, '0');
    const d = String(utcDate.getUTCDate()).padStart(2, '0');
    return `${y}-${m}-${d}`;
}

function formatUtcTimestamp(ticks: bigint): string {
    return new Date(msFloorOfTicks(ticks)).toISOString();
}

function matchesReservationMode(r: ParsedRestrictions | undefined, mode: ChargingSessionPeriodMode): boolean {
    if (mode === 'reservation')
        return r?.reservation === 'RESERVATION';
    if (mode === 'reservationExpires')
        return r?.reservation === 'RESERVATION_EXPIRES';
    return r?.reservation === undefined;
}

function restrictionsHold(r: ParsedRestrictions | undefined,
                          mode: ChargingSessionPeriodMode,
                          localDate: string,
                          localTimeMinutes: number,
                          localDayOfWeek: number,
                          prevDayOfWeek: number,
                          elapsedSeconds: NetDecimal,
                          positiveDuration: boolean,
                          sampleEnergyWh: NetDecimal,
                          positiveEnergy: boolean,
                          powerW: NetDecimal | undefined,
                          currentA: NetDecimal | undefined): boolean {

    if (!matchesReservationMode(r, mode))
        return false;

    if (r === undefined)
        return true;

    if (r.startDate !== undefined && localDate < r.startDate)
        return false;

    if (r.endDate !== undefined && localDate >= r.endDate)
        return false;

    if (r.startTimeMinutes !== undefined && r.endTimeMinutes !== undefined && r.endTimeMinutes < r.startTimeMinutes) {
        const inEvening = localTimeMinutes >= r.startTimeMinutes && (r.daysOfWeek.size === 0 || r.daysOfWeek.has(localDayOfWeek));
        const inMorning = localTimeMinutes <  r.endTimeMinutes   && (r.daysOfWeek.size === 0 || r.daysOfWeek.has(prevDayOfWeek));
        if (!inEvening && !inMorning)
            return false;
    }
    else {
        if (r.startTimeMinutes !== undefined && localTimeMinutes < r.startTimeMinutes)
            return false;
        if (r.endTimeMinutes !== undefined && localTimeMinutes >= r.endTimeMinutes)
            return false;
        if (r.daysOfWeek.size > 0 && !r.daysOfWeek.has(localDayOfWeek))
            return false;
    }

    if (r.minDuration !== undefined && elapsedSeconds.compareTo(r.minDuration) < 0)
        return false;

    if (r.maxDuration !== undefined) {
        const zeroPointMatch = !positiveDuration &&
                               r.minDuration?.equals(NetDecimal.ZERO) === true &&
                               r.maxDuration.equals(NetDecimal.ZERO) &&
                               elapsedSeconds.equals(NetDecimal.ZERO);
        if (elapsedSeconds.compareTo(r.maxDuration) >= 0 && !zeroPointMatch)
            return false;
    }

    if (r.minEnergy !== undefined && sampleEnergyWh.compareTo(r.minEnergy) < 0)
        return false;

    if (r.maxEnergy !== undefined) {
        const zeroEnergyMatch = !positiveEnergy &&
                                r.minEnergy?.equals(NetDecimal.ZERO) === true &&
                                r.maxEnergy.equals(NetDecimal.ZERO) &&
                                sampleEnergyWh.equals(NetDecimal.ZERO);
        if (sampleEnergyWh.compareTo(r.maxEnergy) >= 0 && !zeroEnergyMatch)
            return false;
    }

    if (r.minPower !== undefined && (powerW === undefined || powerW.compareTo(r.minPower) < 0))
        return false;

    if (r.maxPower !== undefined) {
        const exactZeroOrPoint = r.minPower !== undefined && r.minPower.equals(r.maxPower) && powerW?.equals(r.maxPower) === true;
        if ((powerW === undefined || powerW.compareTo(r.maxPower) >= 0) && !exactZeroOrPoint)
            return false;
    }

    if (r.minCurrent !== undefined && (currentA === undefined || currentA.compareTo(r.minCurrent) < 0))
        return false;

    if (r.maxCurrent !== undefined) {
        const exactPoint = r.minCurrent !== undefined && r.minCurrent.equals(r.maxCurrent) && currentA?.equals(r.maxCurrent) === true;
        if ((currentA === undefined || currentA.compareTo(r.maxCurrent) >= 0) && !exactPoint)
            return false;
    }

    return true;

}

function scaleLimit(limit: ParsedPriceLimit | undefined, percent: NetDecimal): ParsedPriceLimit | undefined {
    if (limit === undefined)
        return undefined;
    const factor = HUNDRED.minus(percent);
    return {
        excludingVAT: limit.excludingVAT.times(factor).dividedBy(HUNDRED),
        includingVAT: limit.includingVAT === undefined ? undefined : limit.includingVAT.times(factor).dividedBy(HUNDRED),
    };
}


/**
 * Parses and evaluates a deterministic charging session cost calculation request from raw JSON
 * (SPECIFICATION.md, section 14.8).
 */
export function calculateChargingSessionCostFromJSON(requestJSON: JSONValue): ChargingSessionCost {

    if (!isObject(requestJSON))
        throw new POIError('The tariff calculation request must be a JSON object!');

    for (const key of Object.keys(requestJSON))
        if (!REQUEST_KEYS.has(key))
            throw new POIError(`Unknown tariff calculation request property '${key}'!`);

    const rawPeriods = get(requestJSON, 'periods');

    if (!isArray(rawPeriods))
        throw new POIError("The tariff calculation request needs 'periods' as a JSON array!");

    if (rawPeriods.length === 0 || rawPeriods.length > MAX_PERIODS)
        throw new POIError(`The 'periods' array must contain between 1 and ${MAX_PERIODS} entries!`);

    const periods: ChargingSessionPeriodInput[] = rawPeriods.map(item => {
        if (!isObject(item))
            throw new POIError("Every entry of 'periods' must be a JSON object!");
        for (const key of Object.keys(item))
            if (!PERIOD_KEYS.has(key))
                throw new POIError(`Unknown charging session period property '${key}'!`);
        const startVal = get(item, 'startTimestamp');
        const endVal   = get(item, 'endTimestamp');
        parseStrictTimestampTicks(startVal, 'startTimestamp');
        parseStrictTimestampTicks(endVal,   'endTimestamp');
        const modeVal = get(item, 'mode');
        let mode: ChargingSessionPeriodMode = 'charging';
        if (modeVal !== undefined) {
            if (typeof modeVal !== 'string' || !MODES.has(modeVal))
                throw new POIError(`Invalid charging session period mode '${typeof modeVal === 'string' ? modeVal : JSON.stringify(modeVal)}'!`);
            mode = modeVal as ChargingSessionPeriodMode;
        }
        const energyKWh = optionalDecimalFromJSON(item, 'energyKWh');
        const powerW    = optionalDecimalFromJSON(item, 'powerW');
        const currentA  = optionalDecimalFromJSON(item, 'currentA');
        return {
            startTimestamp: startVal as string,
            endTimestamp:   endVal as string,
            mode,
            ...(energyKWh === undefined ? {} : { energyKWh }),
            ...(powerW    === undefined ? {} : { powerW }),
            ...(currentA  === undefined ? {} : { currentA }),
        };
    });

    const rawTariff = get(requestJSON, 'tariff');
    if (rawTariff !== undefined && !isObject(rawTariff))
        throw new POIError("The 'tariff' must be a JSON object!");

    const rawStatementElements = get(requestJSON, 'priceStatementElements');
    let priceStatementElements: JSONObject[] | undefined;
    if (rawStatementElements !== undefined) {
        if (!isArray(rawStatementElements) || rawStatementElements.length === 0)
            throw new POIError("The 'priceStatementElements' must be a non-empty JSON array!");
        priceStatementElements = rawStatementElements.map(elem => {
            if (!isObject(elem))
                throw new POIError("Every entry of 'priceStatementElements' must be a JSON object!");
            return elem;
        });
    }

    const rawOffer = get(requestJSON, 'offer');
    if (rawOffer !== undefined && !isObject(rawOffer))
        throw new POIError("The 'offer' must be a JSON object!");

    const rawZone = get(requestJSON, 'timeZone');
    if (rawZone !== undefined && typeof rawZone !== 'string')
        throw new POIError("The 'timeZone' must be a JSON string!");

    return calculateChargingSessionCost({
        periods,
        ...(rawTariff              === undefined ? {} : { tariff: rawTariff }),
        ...(priceStatementElements === undefined ? {} : { priceStatementElements }),
        ...(rawOffer               === undefined ? {} : { offer: rawOffer }),
        ...(rawZone                === undefined ? {} : { timeZone: rawZone }),
    });

}


/**
 * Deterministically calculates the cost of a charging session over effective POI charging tariffs, price statement
 * overrides, and charging tariff offers (SPECIFICATION.md, section 14.8; profile `"wwcp-poi-tariff-calculation/v1"`).
 */
export function calculateChargingSessionCost(options: CalculateChargingSessionCostOptions): ChargingSessionCost {

    if (options.periods.length === 0 || options.periods.length > MAX_PERIODS)
        throw new POIError(`The 'periods' list must contain between 1 and ${MAX_PERIODS} entries!`);

    let timeZone: TimeZone = UTC;

    if (options.timeZone !== undefined) {
        const trimmedZone = trimmed(options.timeZone);
        if (trimmedZone === '' || !knownTimeZone(trimmedZone))
            throw new POIError(`The time zone '${trimmedZone === '' ? options.timeZone : trimmedZone}' is no time zone of a region of the IANA time zone database this reader knows!`);
        timeZone = timeZoneNamed(trimmedZone);
    }

    const periods: ParsedPeriod[] = options.periods.map((p, index) => {
        const startTicks = parseStrictTimestampTicks(p.startTimestamp, 'startTimestamp');
        const endTicks   = parseStrictTimestampTicks(p.endTimestamp,   'endTimestamp');
        if (endTicks < startTicks)
            throw new POIError(`Period ${index}: endTimestamp must not be before startTimestamp!`);
        if (endTicks - startTicks > MAX_PERIOD_TICKS)
            throw new POIError(`Period ${index}: duration must not exceed 366 days!`);
        const mode = p.mode ?? 'charging';
        if (!MODES.has(mode))
            throw new POIError(`Invalid charging session period mode '${mode}'!`);
        const energyKWh = p.energyKWh === undefined ? NetDecimal.ZERO : toNetDecimal(p.energyKWh, 'energyKWh');
        if (energyKWh.isNegative())
            throw new POIError(`Period ${index}: energyKWh must not be negative!`);
        if (mode !== 'charging' && energyKWh.compareTo(NetDecimal.ZERO) > 0)
            throw new POIError(`Period ${index}: energyKWh must be 0 when mode is '${mode}'!`);
        const powerW   = p.powerW   === undefined ? undefined : toNetDecimal(p.powerW,   'powerW');
        const currentA = p.currentA === undefined ? undefined : toNetDecimal(p.currentA, 'currentA');
        if (powerW?.isNegative() === true)
            throw new POIError(`Period ${index}: powerW must not be negative!`);
        if (currentA?.isNegative() === true)
            throw new POIError(`Period ${index}: currentA must not be negative!`);
        return { startTicks, endTicks, energyKWh, mode, powerW, currentA };
    });

    if (periods.some(p => p.mode === 'reservationExpires')) {
        if (periods.length !== 1)
            throw new POIError("A session with mode 'reservationExpires' must consist of a single period!");
    }
    else {
        let seenChargingOrParking = false;
        for (let i = 0; i < periods.length; i++) {
            const p    = itemAt(periods, i);
            const prev = i > 0 ? periods[i - 1] : undefined;
            if (p.mode === 'reservation') {
                if (seenChargingOrParking)
                    throw new POIError(`Period ${i}: a 'reservation' period must not follow charging or parking periods!`);
                if (prev !== undefined && prev.endTicks !== p.startTicks)
                    throw new POIError(`Period ${i}: contiguous reservation periods must match endTimestamp to next startTimestamp!`);
            }
            else if (!seenChargingOrParking) {
                if (prev !== undefined && prev.endTicks > p.startTicks)
                    throw new POIError(`Period ${i}: reservation endTimestamp must not exceed the startTimestamp of charging!`);
                seenChargingOrParking = true;
            }
            else if (prev !== undefined && prev.endTicks !== p.startTicks) {
                throw new POIError(`Period ${i}: contiguous charging and parking periods must match endTimestamp to next startTimestamp!`);
            }
        }
    }

    if (options.tariff !== undefined) {
        const tariffErr = chargingTariff(options.tariff);
        if (tariffErr !== undefined)
            throw new POIError(tariffErr);
    }

    if (options.priceStatementElements !== undefined) {
        if (options.tariff === undefined)
            throw new POIError("Price statement elements require a base 'tariff'!");
        if (options.priceStatementElements.length === 0)
            throw new POIError("The 'priceStatementElements' must not be empty!");
        for (const elem of options.priceStatementElements) {
            const elemErr = tariffElement(elem);
            if (elemErr !== undefined)
                throw new POIError(elemErr);
        }
    }

    if (options.offer !== undefined) {
        const offerErr = chargingTariffOffer(options.offer);
        if (offerErr !== undefined)
            throw new POIError(offerErr);
    }

    const tariffCurrency  = options.tariff === undefined ? undefined : (typeof get(options.tariff, 'currency') === 'string' ? get(options.tariff, 'currency') as string : undefined);
    const tariffElemsJSON = options.tariff === undefined ? undefined : (isArray(get(options.tariff, 'elements')) ? (get(options.tariff, 'elements') as JSONValue[]).filter(isObject) : undefined);
    const hasBaseElements = options.priceStatementElements !== undefined || (tariffElemsJSON !== undefined && tariffElemsJSON.length > 0);

    if (options.tariff !== undefined && (tariffCurrency === undefined || !hasBaseElements))
        throw new POIError('An effective charging tariff must have a currency and at least one element!');

    const offerPriceObj = options.offer === undefined ? undefined : (isObject(get(options.offer, 'chargingTariff')) ? get(options.offer, 'chargingTariff') as JSONObject : undefined);
    const offerDiscObj  = options.offer === undefined ? undefined : (isObject(get(options.offer, 'discount'))       ? get(options.offer, 'discount')       as JSONObject : undefined);

    if (options.tariff === undefined && offerPriceObj === undefined)
        throw new POIError("At least one of a complete 'tariff' or an 'offer' with its own 'chargingTariff' is required!");

    if (offerDiscObj !== undefined && options.tariff === undefined)
        throw new POIError("An offer carrying a 'discount' requires a base 'tariff'!");

    const offerCurrency = offerPriceObj === undefined ? undefined : get(offerPriceObj, 'currency') as string;
    const currency      = tariffCurrency ?? offerCurrency ?? '';

    if (tariffCurrency !== undefined && offerCurrency !== undefined && tariffCurrency !== offerCurrency)
        throw new POIError(`The currency '${offerCurrency}' of the offer's chargingTariff does not match the currency '${tariffCurrency}' of the base tariff!`);

    const baseElements: ParsedElement[]  = options.tariff === undefined
                                               ? []
                                               : (options.priceStatementElements ?? tariffElemsJSON ?? []).map(parseElementModel);

    const offerElements: ParsedElement[] = offerPriceObj === undefined
                                               ? []
                                               : ((get(offerPriceObj, 'elements') as JSONValue[]).filter(isObject)).map(parseElementModel);

    const parsedOffer: Offer | undefined = options.offer === undefined ? undefined : offerOf(options.offer);
    const validFrom = options.tariff === undefined ? undefined : get(options.tariff, 'validFrom');
    const validUntil = options.tariff === undefined ? undefined : get(options.tariff, 'validUntil');
    const tariffValidFromTicks = validFrom === undefined ? undefined : parseStrictTimestampTicks(validFrom, 'validFrom');
    const tariffValidUntilTicks = validUntil === undefined ? undefined : parseStrictTimestampTicks(validUntil, 'validUntil');

    let discountPercent: NetDecimal | undefined;
    const discountDimensions = new Set<string>();
    let discountedBaseElements: ParsedElement[] | undefined;

    if (offerDiscObj !== undefined) {
        discountPercent = toNetDecimal(get(offerDiscObj, 'percent'), 'percent');
        const dimsArr   = get(offerDiscObj, 'dimensions');
        if (isArray(dimsArr))
            for (const dim of dimsArr)
                if (typeof dim === 'string')
                    discountDimensions.add(dim);
        const factor = HUNDRED.minus(discountPercent);
        discountedBaseElements = baseElements.map(element => ({
            restrictions:    element.restrictions,
            priceComponents: element.priceComponents.map(comp =>
                discountDimensions.size === 0 || discountDimensions.has(comp.type)
                    ? { ...comp, price: comp.price.times(factor).dividedBy(HUNDRED) }
                    : comp),
        }));
    }

    const firstNonRes       = periods.find(p => p.mode !== 'reservation') ?? itemAt(periods, 0);
    const sessionStartTicks = firstNonRes.startTicks;
    const buckets           = new Map<string, BucketAccumulator>();
    let offerAppliedAll     = parsedOffer !== undefined;

    let totalEnergyKWh             = NetDecimal.ZERO;
    let chargingDurationSeconds    = NetDecimal.ZERO;
    let parkingDurationSeconds     = NetDecimal.ZERO;
    let reservationDurationSeconds = NetDecimal.ZERO;
    let cumulativeEnergyWh         = NetDecimal.ZERO;

    const offerAppliesOnSlice = (sliceStartTicks: bigint, positiveDuration: boolean): boolean => {
        if (parsedOffer === undefined)
            return false;
        const startMs = msFloorOfTicks(sliceStartTicks);
        if (positiveDuration) {
            if (parsedOffer.notBefore !== undefined && sliceStartTicks < parsedOffer.notBefore)
                return false;
            if (parsedOffer.notAfter !== undefined && sliceStartTicks >= parsedOffer.notAfter)
                return false;
            const unbounded: Offer = { ...parsedOffer, notBefore: undefined, notAfter: undefined };
            return appliesAt(unbounded, startMs, timeZone);
        }
        if ((parsedOffer.notBefore !== undefined && sliceStartTicks < parsedOffer.notBefore) ||
            (parsedOffer.notAfter  !== undefined && sliceStartTicks > parsedOffer.notAfter))
            return false;
        const unbounded: Offer = { ...parsedOffer, notBefore: undefined, notAfter: undefined };
        return appliesAt(unbounded, startMs, timeZone);
    };

    const getBucket = (sel: SelectedComponent): BucketAccumulator => {
        let bucket = buckets.get(sel.key);
        if (bucket === undefined) {
            bucket = { source: sel.source, elementIndex: sel.elementIndex, component: sel.component, order: buckets.size, rawQuantity: NetDecimal.ZERO, hasSample: false };
            buckets.set(sel.key, bucket);
        }
        return bucket;
    };

    const selectCell = (sourceOf: (type: ChargingDimensionType) => 'tariff' | 'offer',
                        elements: readonly ParsedElement[],
                        sliceStartTicks: bigint,
                        positiveDuration: boolean,
                        sampleEnergyWh: NetDecimal,
                        positiveEnergy: boolean,
                        period: ParsedPeriod,
                        periodIndex: number): CellSelection => {

        const startMs          = msFloorOfTicks(sliceStartTicks);
        const localMs          = startMs + timeZone.offsetAt(startMs) * MINUTE_MS;
        const localDateObj     = new Date(localMs);
        const localDate        = formatDateYYYYMMDD(localDateObj);
        const localTimeMinutes = localDateObj.getUTCHours() * 60 + localDateObj.getUTCMinutes();
        const localDayOfWeek   = localDateObj.getUTCDay();
        const prevDayOfWeek    = new Date(Math.floor(localMs / DAY_MS) * DAY_MS - DAY_MS).getUTCDay();
        const elapsedSeconds   = NetDecimal.ofFraction(sliceStartTicks - sessionStartTicks, 7);

        let flat: SelectedComponent | undefined, energy: SelectedComponent | undefined, time: SelectedComponent | undefined,
            parking: SelectedComponent | undefined, maxCurrent: SelectedComponent | undefined, minCurrent: SelectedComponent | undefined;

        for (let eIndex = 0; eIndex < elements.length; eIndex++) {
            const elem = itemAt(elements, eIndex);
            if (!restrictionsHold(elem.restrictions, period.mode, localDate, localTimeMinutes, localDayOfWeek, prevDayOfWeek,
                                  elapsedSeconds, positiveDuration, sampleEnergyWh, positiveEnergy, period.powerW, period.currentA))
                continue;

            for (const comp of elem.priceComponents) {
                const source = sourceOf(comp.type);
                const mk = (): SelectedComponent => ({ source, elementIndex: eIndex, component: comp, key: `${source}:${eIndex}:${comp.type}` });
                if (comp.type === 'FLAT')
                    flat ??= mk();
                else if (comp.type === 'ENERGY' && period.mode === 'charging')
                    energy ??= mk();
                else if (comp.type === 'TIME' && (period.mode === 'charging' || period.mode === 'reservation'))
                    time ??= mk();
                else if (comp.type === 'PARKING_TIME' && period.mode === 'parking')
                    parking ??= mk();
                else if (comp.type === 'MAX_CURRENT' && period.mode === 'charging') {
                    if (period.currentA === undefined)
                        throw new POIError(`Period ${periodIndex}: missing 'currentA' required to bill a MAX_CURRENT price component!`);
                    maxCurrent ??= mk();
                }
                else if (comp.type === 'MIN_CURRENT' && period.mode === 'charging') {
                    if (period.currentA === undefined)
                        throw new POIError(`Period ${periodIndex}: missing 'currentA' required to bill a MIN_CURRENT price component!`);
                    minCurrent ??= mk();
                }
            }
        }

        return { flat, energy, time, parking, maxCurrent, minCurrent };

    };

    for (let pIndex = 0; pIndex < periods.length; pIndex++) {

        const period        = itemAt(periods, pIndex);
        const positiveDur   = period.endTicks > period.startTicks;
        const periodWh      = period.energyKWh.times(THOUSAND);
        const positiveEn    = periodWh.compareTo(NetDecimal.ZERO) > 0;
        const periodSeconds = NetDecimal.ofFraction(period.endTicks - period.startTicks, 7);

        totalEnergyKWh = totalEnergyKWh.plus(period.energyKWh);

        if (period.mode === 'charging')
            chargingDurationSeconds = chargingDurationSeconds.plus(periodSeconds);
        else if (period.mode === 'parking')
            parkingDurationSeconds = parkingDurationSeconds.plus(periodSeconds);
        else if (period.mode === 'reservation')
            reservationDurationSeconds = reservationDurationSeconds.plus(periodSeconds);

        // Collect UTC cut-points inside (period.startTicks, period.endTicks).
        const cutSet = new Set<bigint>([ period.startTicks, period.endTicks ]);
        const addCut = (ticks: bigint): void => {
            if (ticks > period.startTicks && ticks < period.endTicks)
                cutSet.add(ticks);
        };

        if (positiveDur) {
            if (parsedOffer !== undefined) {
                if (parsedOffer.notBefore !== undefined) addCut(parsedOffer.notBefore);
                if (parsedOffer.notAfter  !== undefined) addCut(parsedOffer.notAfter);
                if (parsedOffer.times !== undefined) {
                    for (const [ begin, end ] of [ ...parsedOffer.times.openings, ...parsedOffer.times.closings ]) {
                        addCut(begin);
                        addCut(end);
                    }
                    if (!parsedOffer.times.always) {
                        const week    = regularWeekOfOpeningTimes(parsedOffer.times.json);
                        const lastDay = localDayStartMs(timeZone, msFloorOfTicks(period.endTicks)) + DAY_MS;
                        for (let day = localDayStartMs(timeZone, msFloorOfTicks(period.startTicks)) - DAY_MS; day <= lastDay; day += DAY_MS) {
                            const offset = ((new Date(day).getUTCDay() + 6) % 7) * MINUTES_PER_DAY;
                            for (let minute = 0; minute < MINUTES_PER_DAY; minute++) {
                                if (week[offset + minute] !== 1)
                                    continue;
                                const first = minute;
                                while (minute < MINUTES_PER_DAY && week[offset + minute] === 1)
                                    minute++;
                                addLocalWallClockCuts(day + first  * MINUTE_MS, timeZone, addCut);
                                addLocalWallClockCuts(day + minute * MINUTE_MS, timeZone, addCut);
                            }
                        }
                    }
                }
            }

            const localMinutesToCut = new Set<number>([ 0 ]);

            for (const elem of [ ...baseElements, ...offerElements ]) {
                const r = elem.restrictions;
                if (r === undefined)
                    continue;
                if (r.minDurationTicks !== undefined)
                    addCut(sessionStartTicks + r.minDurationTicks);
                if (r.maxDurationTicks !== undefined)
                    addCut(sessionStartTicks + r.maxDurationTicks);
                if (r.startTimeMinutes !== undefined)
                    localMinutesToCut.add(r.startTimeMinutes);
                if (r.endTimeMinutes !== undefined)
                    localMinutesToCut.add(r.endTimeMinutes);
            }

            const sortedMinutes = [ ...localMinutesToCut ].sort((a, b) => a - b);
            const lastDay       = localDayStartMs(timeZone, msFloorOfTicks(period.endTicks)) + DAY_MS;
            for (let day = localDayStartMs(timeZone, msFloorOfTicks(period.startTicks)) - DAY_MS; day <= lastDay; day += DAY_MS)
                for (const minute of sortedMinutes)
                    addLocalWallClockCuts(day + minute * MINUTE_MS, timeZone, addCut);

            addOffsetTransitionCuts(period.startTicks, period.endTicks, timeZone, addCut);
        }

        const timePoints = [ ...cutSet ].sort((a, b) => a < b ? -1 : a > b ? 1 : 0);
        const sliceCount = positiveDur ? timePoints.length - 1 : 1;

        // Collect energy bands [e_m, e_{m+1}) inside [e0, e1).
        const e0            = cumulativeEnergyWh;
        const e1            = cumulativeEnergyWh.plus(periodWh);
        const energyPoints: NetDecimal[] = [ e0 ];

        if (positiveEn) {
            const extras: NetDecimal[] = [ e1 ];
            for (const elem of [ ...baseElements, ...offerElements ]) {
                const r = elem.restrictions;
                if (r === undefined)
                    continue;
                if (r.minEnergy !== undefined && r.minEnergy.compareTo(e0) > 0 && r.minEnergy.compareTo(e1) < 0)
                    extras.push(r.minEnergy);
                if (r.maxEnergy !== undefined && r.maxEnergy.compareTo(e0) > 0 && r.maxEnergy.compareTo(e1) < 0)
                    extras.push(r.maxEnergy);
            }
            for (const candidate of extras.sort((a, b) => a.compareTo(b)))
                if (!itemAt(energyPoints, energyPoints.length - 1).equals(candidate))
                    energyPoints.push(candidate);
        }

        const bandCount = positiveEn ? energyPoints.length - 1 : 1;
        const grid: CellSelection[][] = [];

        for (let k = 0; k < sliceCount; k++) {
            const sStartTicks = itemAt(timePoints, k);
            const offerActive = offerAppliesOnSlice(sStartTicks, positiveDur);
            if (!offerActive)
                offerAppliedAll = false;

            const usesBaseTariff = !offerActive || offerDiscObj !== undefined;

            if (usesBaseTariff) {
                if (options.tariff === undefined)
                    throw new POIError(`Period ${pIndex}: the offer '${parsedOffer?.id ?? ''}' does not apply throughout the session and no base tariff was given!`);
                if (tariffValidFromTicks !== undefined && sStartTicks < tariffValidFromTicks)
                    throw new POIError(`Period ${pIndex}: slice at '${formatUtcTimestamp(sStartTicks)}' is before the tariff's validFrom '${formatUtcTimestamp(tariffValidFromTicks)}'!`);
                if (tariffValidUntilTicks !== undefined && sStartTicks >= tariffValidUntilTicks)
                    throw new POIError(`Period ${pIndex}: slice at '${formatUtcTimestamp(sStartTicks)}' is not before the tariff's validUntil '${formatUtcTimestamp(tariffValidUntilTicks)}'!`);
            }

            const sourceOf = (dim: ChargingDimensionType): 'tariff' | 'offer' =>
                offerActive && (offerPriceObj !== undefined || (offerDiscObj !== undefined && (discountDimensions.size === 0 || discountDimensions.has(dim))))
                    ? 'offer'
                    : 'tariff';
            const activeElements = offerActive && offerPriceObj !== undefined
                                       ? offerElements
                                       : offerActive && discountedBaseElements !== undefined
                                             ? discountedBaseElements
                                             : baseElements;

            for (const elem of activeElements) {
                if (!matchesReservationMode(elem.restrictions, period.mode))
                    continue;
                const r = elem.restrictions;
                if (r !== undefined) {
                    if ((r.minPower !== undefined || r.maxPower !== undefined) && period.powerW === undefined)
                        throw new POIError(`Period ${pIndex}: missing 'powerW' required to evaluate power restrictions!`);
                    if ((r.minCurrent !== undefined || r.maxCurrent !== undefined) && period.currentA === undefined)
                        throw new POIError(`Period ${pIndex}: missing 'currentA' required to evaluate current restrictions!`);
                }
            }

            const row: CellSelection[] = [];
            for (let m = 0; m < bandCount; m++)
                row.push(selectCell(sourceOf, activeElements, sStartTicks, positiveDur, itemAt(energyPoints, m), positiveEn, period, pIndex));
            grid.push(row);
        }

        if (positiveEn) {
            if (sliceCount > 1) {
                for (let m = 0; m < bandCount; m++) {
                    const firstKey = itemAt(itemAt(grid, 0), m).energy?.key;
                    for (let k = 1; k < sliceCount; k++)
                        if (itemAt(itemAt(grid, k), m).energy?.key !== firstKey)
                            throw new POIError(`Period ${pIndex}: ambiguous energy distribution across a time or offer boundary; an intermediate meter reading is required!`);
                }
            }
            if (bandCount > 1) {
                for (let k = 0; k < sliceCount; k++) {
                    const first = itemAt(itemAt(grid, k), 0);
                    for (let m = 1; m < bandCount; m++) {
                        const other = itemAt(itemAt(grid, k), m);
                        if (other.flat?.key       !== first.flat?.key       ||
                            other.time?.key       !== first.time?.key       ||
                            other.parking?.key    !== first.parking?.key    ||
                            other.maxCurrent?.key !== first.maxCurrent?.key ||
                            other.minCurrent?.key !== first.minCurrent?.key)
                            throw new POIError(`Period ${pIndex}: ambiguous time distribution across an energy threshold; an intermediate meter reading is required!`);
                    }
                }
            }
        }

        if (positiveEn) {
            for (let m = 0; m < bandCount; m++) {
                const bandWh = itemAt(energyPoints, m + 1).minus(itemAt(energyPoints, m));
                const sel    = itemAt(itemAt(grid, 0), m).energy;
                if (sel !== undefined) {
                    const b = getBucket(sel);
                    b.rawQuantity = b.rawQuantity.plus(bandWh);
                }
            }
        }

        for (let k = 0; k < sliceCount; k++) {
            const sStartTicks = itemAt(timePoints, k);
            const sEndTicks   = positiveDur ? itemAt(timePoints, k + 1) : period.startTicks;
            const sliceSec    = NetDecimal.ofFraction(sEndTicks - sStartTicks, 7);
            const cell        = itemAt(itemAt(grid, k), 0);

            if (cell.flat !== undefined)
                getBucket(cell.flat).rawQuantity = NetDecimal.of(1);

            if (positiveDur && sliceSec.compareTo(NetDecimal.ZERO) > 0) {
                if ((period.mode === 'charging' || period.mode === 'reservation') && cell.time !== undefined) {
                    const b = getBucket(cell.time);
                    b.rawQuantity = b.rawQuantity.plus(sliceSec);
                }
                if (period.mode === 'parking' && cell.parking !== undefined) {
                    const b = getBucket(cell.parking);
                    b.rawQuantity = b.rawQuantity.plus(sliceSec);
                }
            }

            if (period.mode === 'charging' && period.currentA !== undefined && period.currentA.compareTo(NetDecimal.ZERO) > 0) {
                if (cell.maxCurrent !== undefined) {
                    const b = getBucket(cell.maxCurrent);
                    if (!b.hasSample || period.currentA.compareTo(b.rawQuantity) > 0) {
                        b.rawQuantity = period.currentA;
                        b.hasSample   = true;
                    }
                }
                if (cell.minCurrent !== undefined) {
                    const b = getBucket(cell.minCurrent);
                    if (!b.hasSample || period.currentA.compareTo(b.rawQuantity) < 0) {
                        b.rawQuantity = period.currentA;
                        b.hasSample   = true;
                    }
                }
            }
        }

        cumulativeEnergyWh = e1;

    }

    const lines: ChargingSessionCostLine[] = [];

    const sortedBuckets = [ ...buckets.values() ].sort((a, b) => {
        const sA = a.source === 'tariff' ? 0 : 1;
        const sB = b.source === 'tariff' ? 0 : 1;
        if (sA !== sB)
            return sA - sB;
        if (a.elementIndex !== b.elementIndex)
            return a.elementIndex - b.elementIndex;
        return a.component.type < b.component.type ? -1 : a.component.type > b.component.type ? 1 : 0;
    });

    for (const bucket of sortedBuckets) {
        if (bucket.component.type !== 'FLAT' && bucket.rawQuantity.compareTo(NetDecimal.ZERO) <= 0)
            continue;

        const step   = bucket.component.stepSize ?? NetDecimal.of(1);
        const billed = bucket.component.type === 'FLAT'
                           ? NetDecimal.of(1)
                           : bucket.rawQuantity.dividedBy(step).ceiling().times(step);

        const divisor = bucket.component.type === 'ENERGY'
                            ? THOUSAND
                            : bucket.component.type === 'TIME' || bucket.component.type === 'PARKING_TIME'
                                  ? HOUR_SECONDS
                                  : NetDecimal.of(1);

        const unitPrice   = bucket.component.price;
        const vatPercent  = bucket.component.vat;
        const netAmount   = unitPrice.times(billed).dividedBy(divisor);
        const grossAmount = vatPercent === undefined
                                ? undefined
                                : unitPrice.times(HUNDRED.plus(vatPercent)).dividedBy(HUNDRED).times(billed).dividedBy(divisor);

        lines.push({
            source:         bucket.source,
            elementIndex:   bucket.elementIndex,
            dimension:      bucket.component.type,
            rawQuantity:    bucket.rawQuantity,
            billedQuantity: billed,
            stepSize:       bucket.component.stepSize,
            unitPrice,
            vatPercent,
            netAmount,
            grossAmount,
        });
    }

    const subtotalNet     = lines.reduce((sum, line) => sum.plus(line.netAmount), NetDecimal.ZERO);
    const allLinesHaveVAT = lines.every(line => line.grossAmount !== undefined);
    const subtotalGross   = allLinesHaveVAT
                                ? lines.reduce((sum, line) => sum.plus(line.grossAmount ?? NetDecimal.ZERO), NetDecimal.ZERO)
                                : undefined;

    let effectiveMinPrice = options.tariff === undefined ? undefined : parsePriceLimit(get(options.tariff, 'minPrice'));
    let effectiveMaxPrice = options.tariff === undefined ? undefined : parsePriceLimit(get(options.tariff, 'maxPrice'));

    if (offerAppliedAll && options.offer !== undefined) {
        if (offerPriceObj !== undefined) {
            effectiveMinPrice = parsePriceLimit(get(offerPriceObj, 'minPrice'));
            effectiveMaxPrice = parsePriceLimit(get(offerPriceObj, 'maxPrice'));
        }
        else if (discountPercent !== undefined && discountDimensions.size === 0) {
            effectiveMinPrice = scaleLimit(effectiveMinPrice, discountPercent);
            effectiveMaxPrice = scaleLimit(effectiveMaxPrice, discountPercent);
        }
    }

    const minLimit        = effectiveMinPrice;
    const maxLimit        = effectiveMaxPrice;
    const minTriggeredNet = minLimit !== undefined && subtotalNet.compareTo(minLimit.excludingVAT) < 0;
    const maxTriggeredNet = !minTriggeredNet && maxLimit !== undefined && subtotalNet.compareTo(maxLimit.excludingVAT) > 0;
    const clampedNet      = minLimit !== undefined && subtotalNet.compareTo(minLimit.excludingVAT) < 0
                                ? minLimit.excludingVAT
                                : maxLimit !== undefined && subtotalNet.compareTo(maxLimit.excludingVAT) > 0
                                      ? maxLimit.excludingVAT
                                      : subtotalNet;

    let minTriggeredGross = false;
    let maxTriggeredGross = false;
    let clampedGross      = subtotalGross;

    if (clampedGross !== undefined) {
        if (effectiveMinPrice !== undefined) {
            if (effectiveMinPrice.includingVAT !== undefined) {
                if (clampedGross.compareTo(effectiveMinPrice.includingVAT) < 0) {
                    clampedGross      = effectiveMinPrice.includingVAT;
                    minTriggeredGross = true;
                }
            }
            else if (minTriggeredNet) {
                clampedGross = undefined;
            }
        }

        if (clampedGross !== undefined && effectiveMaxPrice !== undefined) {
            if (effectiveMaxPrice.includingVAT !== undefined) {
                if (clampedGross.compareTo(effectiveMaxPrice.includingVAT) > 0) {
                    clampedGross      = effectiveMaxPrice.includingVAT;
                    maxTriggeredGross = true;
                }
            }
            else if (maxTriggeredNet) {
                clampedGross = undefined;
            }
        }
    }

    const totalExcludingVAT = roundToNearest(clampedNet, currency);
    const totalIncludingVAT = clampedGross === undefined ? undefined : roundToNearest(clampedGross, currency);
    const totalVAT          = totalIncludingVAT === undefined ? undefined : totalIncludingVAT.minus(totalExcludingVAT);

    return {
        currency,
        totalEnergyKWh,
        chargingDurationSeconds,
        parkingDurationSeconds,
        reservationDurationSeconds,
        subtotalExcludingVAT: subtotalNet,
        subtotalIncludingVAT: subtotalGross,
        minPriceApplied:      minTriggeredNet || minTriggeredGross,
        maxPriceApplied:      maxTriggeredNet || maxTriggeredGross,
        totalExcludingVAT,
        totalIncludingVAT,
        totalVAT,
        lines,
    };

}
