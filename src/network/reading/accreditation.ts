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

import { ordinal } from '../../json/canonical.ts';
import { type JSONObject, get, asText } from '../../json/value.ts';
import { ignoringCase } from '../identifications.ts';
import {
    Refused,
    writtenTimestampOf,
    type Checked,
    caught,
    texts,
    text,
    errorOf,
    i18n,
    textError,
    url,
    thrown,
    freeId,
    objects,
    metadata,
    objectsOf,
} from '../poiJSON.ts';
import { contact } from '../poiValues.ts';
import { trimmed } from '../versionTexts.ts';
import { header, keysError, licensesChecked, keysChecked } from './common.ts';

// ---------------------------------------------------------------------------------------------------------------------------
// Calibration laboratories (SPECIFICATION.md 4.1)

/** The standards an accreditation may name (`Accreditation.Standards`). */
export const ACCREDITATION_STANDARDS: readonly string[] = ['ISO/IEC 17025:2017'];

/** The types of items an accreditation may cover (`Accreditation.ItemTypeValues`). */
export const ACCREDITATION_ITEM_TYPES: readonly string[] = ['ChargingStation', 'EnergyMeter'];

/** The properties of an accreditation (`Accreditation.PropertyKeys.All`). */
const ACCREDITATION_PROPERTIES: readonly string[] = [
    'accreditationBody',
    'number',
    'standard',
    'itemTypes',
    'scope',
    'scopeURL',
    'validFrom',
    'validUntil',
];

/** The usages a signing key of a calibration laboratory may name (`CalibrationLaboratory.SigningKeyUsages`). */
export const CALIBRATION_LABORATORY_KEY_USAGES: ReadonlySet<string> = new Set(['party', 'calibrationCertificates']);

/** A timestamp of an accreditation as `Accreditation.TryParseTimestamp` reads it: written as WWCP_POI writes it. */
function accreditationTimestamp(json: JSONObject, property: string): number | undefined | Refused {
    const value = get(json, property);

    if (value === undefined) return undefined;

    if (typeof value !== 'string') return new Refused(`The ${property} of an accreditation must be a text!`);

    return (
        writtenTimestampOf(value) ??
        new Refused(`The ${property} of an accreditation must be written as yyyy-MM-ddTHH:mm:ss.fffZ, not '${value}'!`)
    );
}

/** An accreditation as `Accreditation.TryParse` reads it and its constructor checks it, in their words and order. */
export const accreditation = (json: JSONObject): Checked =>
    caught('an accreditation', () => {
        const unknown = Object.keys(json).find(property => !ACCREDITATION_PROPERTIES.includes(property));

        if (unknown !== undefined) return `An accreditation has no property '${unknown}'!`;

        const itemTypes = texts(json, 'itemTypes', 'types of items of an accreditation');

        const error =
            text(json, 'accreditationBody', 'accreditation body') ??
            text(json, 'number', 'number of an accreditation') ??
            text(json, 'standard', 'standard of an accreditation') ??
            errorOf(itemTypes) ??
            i18n(json, 'scope') ??
            textError(json, 'scopeURL', 'scope URL of an accreditation', url);

        if (error !== undefined) return error;

        const validFrom = accreditationTimestamp(json, 'validFrom');
        if (validFrom instanceof Refused) return validFrom.error;

        const validUntil = accreditationTimestamp(json, 'validUntil');
        if (validUntil instanceof Refused) return validUntil.error;

        const body = get(json, 'accreditationBody') as string | undefined;
        const number = get(json, 'number') as string | undefined;
        const standard = get(json, 'standard') as string | undefined;
        const types = itemTypes as string[];

        if (
            body === undefined ||
            number === undefined ||
            standard === undefined ||
            types.length === 0 ||
            validFrom === undefined ||
            validUntil === undefined
        )
            return 'An accreditation needs its accreditation body, its number, its standard, the types of items it covers, and when it begins and stops holding!';

        if (types.some((type, index) => index > 0 && ordinal(types[index - 1] ?? '', type) > 0))
            return `The types of items of the accreditation '${number}' of '${body}' are written in their ordinal order!`;

        // What its constructor refuses, thrown.
        if (body === '' || trimmed(body) !== body)
            throw thrown(
                `The accreditation body '${body}' of an accreditation must be a nonempty text without leading or trailing white space!`,
                'AccreditationBody',
            );

        if (number === '' || trimmed(number) !== number)
            throw thrown(
                `The number '${number}' of an accreditation of '${body}' must be a nonempty text without leading or trailing white space!`,
                'Number',
            );

        if (!ACCREDITATION_STANDARDS.includes(standard))
            throw thrown(
                `The standard '${standard}' of the accreditation '${number}' of '${body}' is unknown: it is one of ${[
                    ...ACCREDITATION_STANDARDS,
                ]
                    .sort(ordinal)
                    .map(name => `'${name}'`)
                    .join(', ')}!`,
                'Standard',
            );

        const unknownType = types.find(type => !ACCREDITATION_ITEM_TYPES.includes(type));
        if (unknownType !== undefined)
            throw thrown(
                `The type of item '${unknownType}' of the accreditation '${number}' of '${body}' is unknown: it is 'ChargingStation' or 'EnergyMeter'!`,
                'ItemTypes',
            );

        if (new Set(types).size !== types.length)
            throw thrown(`The accreditation '${number}' of '${body}' names each type of item once!`, 'ItemTypes');

        if (validFrom >= validUntil)
            throw thrown(`The accreditation '${number}' of '${body}' must begin to hold before it stops holding!`, 'ValidUntil');

        return undefined;
    });

/** The pair naming an accreditation, its accreditation body and its number, compared without case (`Accreditation.PairComparer`). */
export const accreditationPair = (json: JSONObject): string =>
    `${ignoringCase(asText(get(json, 'accreditationBody')))}\u0000${ignoringCase(asText(get(json, 'number')))}`;

/** The order of accreditations: by their accreditation body, then their number, ordinally (`Accreditation.OrderOf`). */
export const accreditationOrder = (left: JSONObject, right: JSONObject): number =>
    ordinal(asText(get(left, 'accreditationBody')), asText(get(right, 'accreditationBody'))) ||
    ordinal(asText(get(left, 'number')), asText(get(right, 'number')));

/** A calibration laboratory as `CalibrationLaboratory.TryParse` reads it and its constructor checks it: its error, or undefined. */
export const calibrationLaboratory = (json: JSONObject): Checked =>
    caught('a calibration laboratory', () => {
        const id = header(
            json,
            'calibration laboratory identification',
            freeId,
            'calibrationLaboratory',
            'calibration laboratory',
        );

        if (id instanceof Refused) return id.error;

        const name = `the calibration laboratory '${id.text}'`;

        const error =
            i18n(json, 'name') ??
            i18n(json, 'description') ??
            text(json, 'dataSource', 'data source') ??
            contact(json) ??
            objects(json, 'accreditations', 'accreditation', accreditation) ??
            accreditationsInOrder(json, id.text) ??
            keysError(json) ??
            metadata(json);

        if (error !== undefined) return error;

        licensesChecked(json, name);

        const seen = new Set<string>();
        for (const given of objectsOf(get(json, 'accreditations'))) {
            const pair = accreditationPair(given);
            if (seen.has(pair))
                throw thrown(
                    `The accreditation '${asText(get(given, 'number'))}' of '${asText(get(given, 'accreditationBody'))}' of ${name} must not be given twice!`,
                    'Accreditations',
                );
            seen.add(pair);
        }

        keysChecked(json, name, CALIBRATION_LABORATORY_KEY_USAGES);

        return undefined;
    });

/** The accreditations of a laboratory in the ordinal order of their accreditation body, then their number. */
function accreditationsInOrder(json: JSONObject, id: string): Checked {
    const given = objectsOf(get(json, 'accreditations'));
    return given.some((item, index) => index > 0 && accreditationOrder(given[index - 1] ?? item, item) > 0)
        ? `The accreditations of the calibration laboratory '${id}' are written in the ordinal order of their accreditation body, then their number!`
        : undefined;
}
