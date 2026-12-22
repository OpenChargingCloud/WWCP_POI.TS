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

import { withArticle, numberText } from '../../common.ts';
import { Decimal } from '../../json/decimal.ts';
import { type JSONObject, get, isObject, asText, type JSONValue, isArray, isNumber } from '../../json/value.ts';
import {
    Refused,
    context,
    contextOf,
    mandatoryDecimal,
    optionalDecimal,
    type Checked,
    object,
    errorOf,
    enumeration,
    signOf,
    interpolated,
    Thrown,
    timestamp,
    currency,
    caught,
    tariffTemplateId,
    tariffId,
    i18n,
    text,
    textError,
    url,
    ids,
    nonEmpty,
    metadata,
    raise,
    givenTwice,
    twice,
    freeId,
    optionalInteger,
    evseGroupId,
    stationGroupId,
    poolGroupId,
    operatorId,
    providerId,
    thrown,
} from '../poiJSON.ts';
import { energyMix, idsByName, openingTimes } from '../poiValues.ts';
import { trimmed } from '../versionTexts.ts';
import { isGiven, header, idsAt, namesAt } from './common.ts';

/** The names of `ChargingDimensionTypes`. */
const DIMENSIONS = ['ENERGY', 'FLAT', 'MAX_CURRENT', 'MIN_CURRENT', 'PARKING_TIME', 'TIME'];

// ---------------------------------------------------------------------------------------------------------------------------
// Charging tariffs, their templates, groups and offers

/** A price limit as `ChargingPriceLimit.TryParse` reads it: excluding VAT, including it. */
interface PriceLimit {
    readonly excludingVAT: Decimal | undefined;
    readonly includingVAT: Decimal | undefined;
}

function priceLimit(json: JSONObject): PriceLimit | Refused {
    const error = context(
        json,
        contextOf('chargingPriceLimit'),
        `The JSON-LD context of the price limit must be '${contextOf('chargingPriceLimit')}'!`,
    );

    if (error !== undefined) return new Refused(error);

    const excludingVAT = mandatoryDecimal(json, 'excludingVAT', 'price limit excluding VAT');

    if (excludingVAT instanceof Refused) return excludingVAT;

    const includingVAT = optionalDecimal(json, 'includingVAT', 'price limit including VAT');

    if (includingVAT instanceof Refused) return includingVAT;

    if (excludingVAT !== undefined && excludingVAT.mantissa < 0n)
        return new Refused('A price limit excluding VAT must not be negative!');

    if (includingVAT !== undefined && excludingVAT !== undefined && includingVAT.compareTo(excludingVAT) < 0)
        return new Refused('A price limit including VAT must not be less than the one excluding VAT!');

    return { excludingVAT, includingVAT };
}

/** The minimum and the maximum price of a tariff, read, then compared (`ValidatePriceLimits`), of the given owner. */
function priceLimits(json: JSONObject, owner: string): Checked {
    const limits = ['minPrice', 'maxPrice'].map(property => get(json, property));
    const error =
        object(json, 'minPrice', 'minimum price', item => errorOf(priceLimit(item))) ??
        object(json, 'maxPrice', 'maximum price', item => errorOf(priceLimit(item)));

    if (error !== undefined) return error;

    const [min, max] = limits.map(limit => (isObject(limit) ? priceLimit(limit) : undefined));

    if (min === undefined || max === undefined || min instanceof Refused || max instanceof Refused) return undefined;

    const exceeds = (left: Decimal | undefined, right: Decimal | undefined): boolean =>
        left !== undefined && right !== undefined && left.compareTo(right) > 0;

    return exceeds(min.excludingVAT, max.excludingVAT) || exceeds(min.includingVAT, max.includingVAT)
        ? `The minimum price of ${owner} must not exceed its maximum price!`
        : undefined;
}

/** A price component as `ChargingPriceComponent.TryParse` reads it, then what `Validate` refuses of it. */
function priceComponent(json: JSONObject): Checked {
    const type = get(json, 'type');

    const error =
        context(
            json,
            contextOf('chargingPriceComponent'),
            `The JSON-LD context of the price component must be '${contextOf('chargingPriceComponent')}'!`,
        ) ??
        enumeration(json, 'type', 'price component type', DIMENSIONS) ??
        (type === undefined ? 'A price component needs its type!' : undefined);

    if (error !== undefined) return error;

    const price = mandatoryDecimal(json, 'price', 'price');
    if (price instanceof Refused) return price.error;

    const vat = optionalDecimal(json, 'vat', 'VAT');
    if (vat instanceof Refused) return vat.error;

    const stepSize = optionalDecimal(json, 'stepSize', 'step size');
    if (stepSize instanceof Refused) return stepSize.error;

    if (price !== undefined && price.mantissa < 0n)
        return `The price of ${withArticle(`${asText(type)} price component`, false)} must not be negative!`;

    if (vat !== undefined && (vat.mantissa < 0n || vat.compareTo(new Decimal(100n, 0)) > 0))
        return `The VAT of ${withArticle(`${asText(type)} price component`, false)} must be between 0 and 100 percent!`;

    if (type === 'FLAT') return isGiven(get(json, 'stepSize')) ? 'A FLAT price component has no step size!' : undefined;

    return stepSize === undefined || signOf(stepSize) <= 0
        ? `${withArticle(`${asText(type)} price component`)} needs a positive step size!`
        : undefined;
}

/** A time of a day or a date as `TimeOnly.TryParseExact` and `DateOnly.TryParseExact` read it; a number to compare. */
function exactTime(given: string, format: 'HH:mm' | 'yyyy-MM-dd'): number | undefined {
    if (format === 'HH:mm') {
        const match = /^(\d{2}):(\d{2})$/u.exec(given);
        return match !== null && Number(match[1]) <= 23 && Number(match[2]) <= 59
            ? Number(match[1]) * 60 + Number(match[2])
            : undefined;
    }

    const match = /^(\d{4})-(\d{2})-(\d{2})$/u.exec(given);

    if (match === null) return undefined;

    const [year, month, day] = [match[1], match[2], match[3]].map(Number) as [number, number, number];
    const date = new Date(0);
    date.setUTCFullYear(year, month - 1, day);

    return year >= 1 && date.getUTCMonth() === month - 1 && date.getUTCDate() === day ? date.getTime() : undefined;
}

const DAYS_OF_WEEK = ['SUNDAY', 'MONDAY', 'TUESDAY', 'WEDNESDAY', 'THURSDAY', 'FRIDAY', 'SATURDAY'];

/** A day of the week as `ChargingTariffRestrictions` reads it: by its name in upper case, as `Enum.TryParse` takes it. */
function dayOfWeek(value: JSONValue): number | undefined {
    if (typeof value !== 'string' || value !== value.toUpperCase() || /^\d/u.test(value)) return undefined;

    let day = 0;

    for (const part of value.split(',')) {
        const name = trimmed(part);
        const number = /^[+-]?\d+$/u.test(name) ? Number(name) : DAYS_OF_WEEK.indexOf(name);
        if (number < 0 && !/^[+-]?\d+$/u.test(name)) return undefined;
        day |= number;
    }

    return day >= 0 && day <= 6 ? day : undefined;
}

/** The restrictions of a tariff element as `ChargingTariffRestrictions.TryParse` reads them, then constructs them. */
function restrictions(json: JSONObject): Checked {
    try {
        const formats = [
            ['startTime', 'HH:mm'],
            ['endTime', 'HH:mm'],
            ['startDate', 'yyyy-MM-dd'],
            ['endDate', 'yyyy-MM-dd'],
        ] as const;
        const times = new Map<string, number>();

        const error = context(
            json,
            contextOf('chargingTariffRestrictions'),
            `The JSON-LD context of the charging tariff restrictions must be '${contextOf('chargingTariffRestrictions')}'!`,
        );

        if (error !== undefined) return error;

        for (const [property, format] of formats) {
            const value = get(json, property);
            if (value === undefined) continue;
            const time = typeof value === 'string' ? exactTime(value, format) : undefined;
            if (time === undefined) return `Invalid ${property} '${interpolated(value)}', expected ${format}!`;
            times.set(property, time);
        }

        const ranges = ['Energy', 'Current', 'Power', 'Duration'];
        const values = new Map<string, Decimal | undefined>();

        for (const range of ranges)
            for (const bound of ['min', 'max']) {
                const value = optionalDecimal(json, `${bound}${range}`, `${bound}${range}`);
                if (value instanceof Refused) return value.error;
                values.set(`${bound}${range}`, value);
            }

        const days = get(json, 'daysOfWeek');
        const read: number[] = [];

        if (days !== undefined) {
            if (!isArray(days)) return 'The days of the week must be a JSON array!';
            for (const item of days) {
                const day = dayOfWeek(item);
                if (day === undefined) return `Invalid day of the week '${interpolated(item)}'!`;
                read.push(day);
            }
        }

        const reservation = enumeration(json, 'reservation', 'reservation restriction', ['RESERVATION', 'RESERVATION_EXPIRES']);

        if (reservation !== undefined) return reservation;

        for (const range of ranges) {
            const min = values.get(`min${range}`);
            const max = values.get(`max${range}`);
            if ((min !== undefined && min.mantissa < 0n) || (max !== undefined && max.mantissa < 0n))
                throw new Thrown(`The ${range.toLowerCase()} of a charging tariff restriction must not be negative!`);
            if (min !== undefined && max !== undefined && min.compareTo(max) > 0)
                throw new Thrown(
                    `The minimum ${range.toLowerCase()} of a charging tariff restriction must not exceed its maximum!`,
                );
        }

        if (times.has('startTime') && times.get('startTime') === times.get('endTime'))
            throw new Thrown('The start and end times of a charging tariff restriction must differ!');

        const startDate = times.get('startDate');
        const endDate = times.get('endDate');

        if (startDate !== undefined && endDate !== undefined && startDate >= endDate)
            throw new Thrown('The start date of a charging tariff restriction must be before its end date!');

        if (new Set(read).size !== read.length)
            throw new Thrown('A day of the week of a charging tariff restriction must not be given twice!');

        return undefined;
    } catch (e) {
        if (e instanceof Thrown) return `Invalid charging tariff restrictions: ${e.message}`;
        throw e;
    }
}

/** An element of a tariff as `ChargingTariffElement.TryParse` reads it: price components, at least one, and restrictions. */
export function tariffElement(json: JSONObject): Checked {
    const error = context(
        json,
        contextOf('chargingTariffElement'),
        `The JSON-LD context of the charging tariff element must be '${contextOf('chargingTariffElement')}'!`,
    );

    if (error !== undefined) return error;

    const components = get(json, 'priceComponents');

    if (!isArray(components)) return 'A charging tariff element needs its price components as a JSON array!';

    for (const component of components) {
        if (!isObject(component)) return 'A price component must be a JSON object!';
        const componentError = priceComponent(component);
        if (componentError !== undefined) return componentError;
    }

    if (components.length === 0) return 'A charging tariff element needs at least one price component!';

    const restriction = get(json, 'restrictions');

    if (restriction === undefined) return undefined;

    return isObject(restriction)
        ? restrictions(restriction)
        : 'The restrictions of a charging tariff element must be a JSON object!';
}

/** The elements of a tariff, a tariff template or the price of an offer (`ChargingTariff.TryParseElements`). */
function tariffElements(json: JSONObject, owner: string): Checked {
    const value = get(json, 'elements');

    if (value === undefined) return undefined;

    if (!isArray(value)) return `The elements of ${owner} must be a JSON array!`;

    for (const element of value) {
        if (!isObject(element)) return 'A charging tariff element must be a JSON object!';
        const error = tariffElement(element);
        if (error !== undefined) return error;
    }

    return undefined;
}

/** The validity of a tariff or a tariff template, from before it is valid until. */
function validity(json: JSONObject, of: string): Checked {
    const validFrom = timestamp(json, 'validFrom', 'start of the validity');
    const validUntil = timestamp(json, 'validUntil', 'end of the validity');

    return (
        errorOf(validFrom) ??
        errorOf(validUntil) ??
        (typeof validFrom === 'number' && typeof validUntil === 'number' && validFrom >= validUntil
            ? `The ${of} must be valid from before it is valid until!`
            : undefined)
    );
}

/** The currency of a tariff or a tariff template: an ISO 4217 code. */
function tariffCurrency(json: JSONObject, of: string): Checked {
    const value = get(json, 'currency');
    return value === undefined || (typeof value === 'string' && currency(value) !== undefined)
        ? undefined
        : `The currency of the ${of} must be an ISO 4217 code, not '${interpolated(value)}'!`;
}

/** A charging tariff or a charging tariff template, as `ChargingTariff.TryParse` and `ChargingTariffTemplate.TryParse` read them. */
const tariff =
    (template: boolean) =>
    (json: JSONObject): Checked =>
        caught(template ? 'a charging tariff template' : 'a charging tariff', () => {
            const what = template ? 'charging tariff template' : 'charging tariff';
            const id = header(
                json,
                `${what} identification`,
                template ? tariffTemplateId : tariffId,
                template ? 'chargingTariffTemplate' : 'chargingTariff',
                what,
            );

            if (id instanceof Refused) return id.error;

            const of = `${what} '${id.text}'`;

            const error =
                tariffCurrency(json, of) ??
                i18n(json, 'name') ??
                i18n(json, 'description') ??
                text(json, 'dataSource', 'data source') ??
                textError(json, 'tariffURL', 'tariff URL', url) ??
                tariffElements(json, `the ${of}`) ??
                object(json, 'energyMix', 'energy mix', energyMix) ??
                enumeration(json, 'tariffType', 'charging tariff type', [
                    'AD_HOC_PAYMENT',
                    'PROFILE_CHEAP',
                    'PROFILE_FAST',
                    'PROFILE_GREEN',
                    'REGULAR',
                ]) ??
                priceLimits(json, `the ${of}`) ??
                errorOf(ids(json, 'paymentMeans', 'payment means', nonEmpty)) ??
                errorOf(ids(json, 'paymentBrands', 'payment brand', nonEmpty)) ??
                validity(json, of) ??
                (template ? undefined : errorOf(ids(json, 'templateIds', 'template identification', tariffTemplateId))) ??
                metadata(json);

            if (error !== undefined) return error;

            if (!template) raise(givenTwice(idsAt(json, 'templateIds', tariffTemplateId), `template of the ${of}`));

            raise(givenTwice(namesAt(json, 'paymentMeans'), `payment means of the ${of}`));
            raise(givenTwice(namesAt(json, 'paymentBrands'), `payment brand of the ${of}`));

            return undefined;
        });

export const chargingTariff = tariff(false);

export const chargingTariffTemplate = tariff(true);

/** The price of an offer as `ChargingTariffOfferPrice.TryParse` reads it, of the given owner. */
function offerPrice(json: JSONObject, owner: string): Checked {
    const forbidden = ['@id', 'tariffType', 'validFrom', 'validUntil', 'templateIds', 'created', 'lastChange'].find(
        property => get(json, property) !== undefined,
    );

    if (forbidden !== undefined) return `The price of ${owner} must not have a '${forbidden}'!`;

    const priceCurrency = get(json, 'currency');
    const elements = get(json, 'elements');

    const error =
        context(
            json,
            contextOf('chargingTariffOfferPrice'),
            `The JSON-LD context of the price of ${owner} must be '${contextOf('chargingTariffOfferPrice')}'!`,
        ) ??
        (typeof priceCurrency === 'string' && currency(priceCurrency) !== undefined
            ? undefined
            : `The currency of the price of ${owner} must be an ISO 4217 code!`) ??
        textError(json, 'tariffURL', 'tariff URL', url) ??
        tariffElements(json, `the price of ${owner}`) ??
        (!isArray(elements) || elements.length === 0 ? `The price of ${owner} must have at least one element!` : undefined) ??
        object(json, 'energyMix', 'energy mix', energyMix) ??
        priceLimits(json, `the price of ${owner}`) ??
        errorOf(ids(json, 'paymentMeans', 'payment means', nonEmpty)) ??
        errorOf(ids(json, 'paymentBrands', 'payment brand', nonEmpty));

    if (error !== undefined) return error;

    if (twice(namesAt(json, 'paymentMeans')) !== undefined)
        return 'A payment means of a charging tariff offer must not be given twice!';

    if (twice(namesAt(json, 'paymentBrands')) !== undefined)
        return 'A payment brand of a charging tariff offer must not be given twice!';

    return undefined;
}

/** The discount of an offer as `ChargingTariffDiscount.TryParse` reads it; the percentage as .NET writes it, here invariantly. */
function discount(json: JSONObject): Checked {
    const percent = get(json, 'percent');

    const error =
        context(
            json,
            contextOf('chargingTariffDiscount'),
            `The JSON-LD context of the discount must be '${contextOf('chargingTariffDiscount')}'!`,
        ) ??
        (isNumber(percent) ? undefined : 'The percentage of a discount must be a number!') ??
        (percent instanceof Decimal &&
        percent.scale === 0 &&
        (percent.mantissa > 79228162514264337593543950335n || percent.mantissa < -79228162514264337593543950335n)
            ? 'The percentage of a discount must be above 0 and at most 100!'
            : undefined) ??
        errorOf(idsByName(json, 'dimensions', 'dimension of a discount', DIMENSIONS)) ??
        (isArray(get(json, 'dimensions')) && (get(json, 'dimensions') as JSONValue[]).length === 0
            ? 'The dimensions of a discount must not be empty: without them, it reduces all of them!'
            : undefined);

    if (error !== undefined || !isNumber(percent)) return error;

    const value = percent instanceof Decimal ? percent : new Decimal(BigInt(percent), 0);

    if (value.mantissa <= 0n || value.compareTo(new Decimal(100n, 0)) > 0)
        return `The percentage of a discount must be above 0 and at most 100, not ${numberText(value)}! (Parameter 'Percent')`;

    const dimensions = idsByName(json, 'dimensions', '', []) as string[];

    return new Set(dimensions).size !== dimensions.length
        ? "A dimension of a discount must not be given twice! (Parameter 'Dimensions')"
        : undefined;
}

/** A charging tariff offer as `ChargingTariffOffer.TryParse` reads it, of a charging station operator or an e-mobility provider. */
export const chargingTariffOffer = (json: JSONObject): Checked =>
    caught('a charging tariff offer', () => {
        const id = header(json, 'charging tariff offer identification', freeId, 'chargingTariffOffer', 'charging tariff offer');

        if (id instanceof Refused) return id.error;

        const owner = `the charging tariff offer '${id.text}'`;
        const price = get(json, 'chargingTariff');
        const reduction = get(json, 'discount');
        const notBefore = timestamp(json, 'notBefore', 'notBefore of the charging tariff offer');
        const notAfter = timestamp(json, 'notAfter', 'notAfter of the charging tariff offer');
        const maximum = optionalInteger(json, 'maxSessionsPerContract', 'maximum of sessions per contract');

        const error =
            i18n(json, 'name') ??
            i18n(json, 'description') ??
            text(json, 'dataSource', 'data source') ??
            (price === undefined
                ? undefined
                : isObject(price)
                  ? offerPrice(price, owner)
                  : `The price of ${owner} must be a JSON object!`) ??
            (reduction === undefined
                ? undefined
                : isObject(reduction)
                  ? discount(reduction)
                  : `The discount of ${owner} must be a JSON object!`) ??
            errorOf(ids(json, 'EVSEGroupIds', 'EVSE group identification', evseGroupId)) ??
            errorOf(ids(json, 'chargingStationGroupIds', 'charging station group identification', stationGroupId)) ??
            errorOf(ids(json, 'chargingPoolGroupIds', 'charging pool group identification', poolGroupId)) ??
            errorOf(ids(json, 'chargingStationOperatorIds', 'charging station operator identification', operatorId)) ??
            errorOf(ids(json, 'eMobilityProviderIds', 'e-mobility provider identification', providerId)) ??
            errorOf(notBefore) ??
            errorOf(notAfter) ??
            object(json, 'openingTimes', 'opening times', openingTimes) ??
            enumeration(json, 'sessions', 'sessions of the charging tariff offer', ['adHoc', 'contract']) ??
            errorOf(maximum) ??
            (typeof maximum === 'number' && maximum < 1
                ? `The maximum of sessions per contract of ${owner} must be at least 1!`
                : undefined) ??
            metadata(json);

        if (error !== undefined) return error;

        if ((price === undefined) === (reduction === undefined))
            throw thrown(
                `The charging tariff offer '${id.text}' must have exactly one of a price of its own and a discount!`,
                'ChargingTariff',
            );

        raise(givenTwice(idsAt(json, 'EVSEGroupIds', evseGroupId), `EVSE group of ${owner}`));
        raise(givenTwice(idsAt(json, 'chargingStationGroupIds', stationGroupId), `charging station group of ${owner}`));
        raise(givenTwice(idsAt(json, 'chargingPoolGroupIds', poolGroupId), `charging pool group of ${owner}`));
        raise(givenTwice(idsAt(json, 'chargingStationOperatorIds', operatorId), `charging station operator of ${owner}`));
        raise(givenTwice(idsAt(json, 'eMobilityProviderIds', providerId), `e-mobility provider of ${owner}`));

        if (
            ['EVSEGroupIds', 'chargingStationGroupIds', 'chargingPoolGroupIds', 'chargingStationOperatorIds'].every(
                property => idsAt(json, property, freeId).length === 0,
            )
        )
            throw thrown(
                `The charging tariff offer '${id.text}' must name at least one EVSE group, charging station group, charging pool group or charging station operator!`,
                'EVSEGroupIds',
            );

        if (typeof notBefore === 'number' && typeof notAfter === 'number' && notAfter < notBefore)
            throw thrown(`The notAfter of the charging tariff offer '${id.text}' must not be before its notBefore!`, 'NotAfter');

        return undefined;
    });
