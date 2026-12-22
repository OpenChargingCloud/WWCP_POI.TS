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

import { Decimal } from '../../json/decimal.ts';
import { type JSONObject, get, asText, type JSONValue } from '../../json/value.ts';
import { hermodURL } from '../evTaler.ts';
import { readPartyKeys, checkPartyKeys } from '../partyKeys.ts';
import {
    type Id,
    Refused,
    mandatoryId,
    entityContext,
    ids,
    keyed,
    freeId,
    objectsOf,
    valueText,
    idOf,
    thrown,
    optionalDecimal,
    signOf,
    type Checked,
    i18n,
    text,
    twice,
} from '../poiJSON.ts';
import { trimmed } from '../versionTexts.ts';

/** An identification, then the JSON-LD context of its kind (`chargingPool`), as every entity reads them first. */
export function header(
    json: JSONObject,
    description: string,
    parser: (text: string) => Id | undefined,
    kind: string,
    what: string,
): Id | Refused {
    const id = mandatoryId(json, '@id', description, parser);

    if (id instanceof Refused) return id;

    const error = entityContext(json, kind, what, id.text);

    return error === undefined ? id : new Refused(error);
}

/** The identifications of the given property, as their type reads them; none of those it refuses, which was read before. */
export const idsAt = (json: JSONObject, property: string, parser: (text: string) => Id | undefined): Id[] => {
    const read = ids(json, property, '', parser);
    return read instanceof Refused ? [] : read;
};

/** The texts of the given property compared without case, e.g. payment options, as their type compares them. */
export const namesAt = (json: JSONObject, property: string): Id[] => keyed(idsAt(json, property, freeId).map(id => id.text));

/** The images of an entity, by the text of their URL (`POIJSON.Distinct(images, image => image.URL.ToString())`). */
export const imagesAt = (json: JSONObject): Id[] =>
    objectsOf(get(json, 'images')).map(item => {
        const given = get(item, 'url');
        const text = given === undefined ? '' : (hermodURL(trimmed(valueText(given) ?? ''))?.text ?? '');
        return { text, key: text };
    });

/** The release of every transparency software status, as `TransparencySoftware_Id` compares them. */
export const releasesAt = (json: JSONObject): Id[] =>
    objectsOf(get(json, 'transparencySoftwareStatus')).flatMap(status => {
        const id = idOf(status, freeId, 'transparencySoftwareId');
        return id === undefined ? [] : [id];
    });

/** The keys of measurements of an entity, by their identification, compared ordinally (`MeasurementPublicKey.Ordered`). */
export const publicKeysAt = (json: JSONObject): Id[] =>
    objectsOf(get(json, 'publicKeys')).map(key => ({ text: asText(key['@id']), key: asText(key['@id']) }));

/** The children of a POICollection given twice, the later one named: "The EVSE 'X' of the charging station 'Y' must not be given twice!". */
export function collection(
    items: readonly JSONObject[],
    parser: (text: string) => Id | undefined,
    description: string,
    owner?: string,
): void {
    const seen = new Set<string>();

    for (const item of items) {
        const id = idOf(item, parser);
        if (id === undefined) continue;
        if (seen.has(id.key))
            throw thrown(
                `The ${description} '${id.text}'${owner === undefined ? '' : ` of ${owner}`} must not be given twice!`,
                'Children',
            );
        seen.add(id.key);
    }
}

/** The names of the flags of `CurrentTypes` and `ChargingModes`. */
export const CURRENT_TYPES = ['AC_OnePhase', 'AC_ThreePhases', 'DC'];

export const CHARGING_MODES = ['Mode_1', 'Mode_2', 'Mode_3', 'Mode_4', 'CHAdeMO'];

export const isNegative = (value: Decimal | undefined | Refused): boolean => value instanceof Decimal && value.mantissa < 0n;

/** Whether a value Styx reads as optional is given: neither missing nor null. */
export const isGiven = (value: JSONValue | undefined): boolean => value !== undefined && value !== null;

/** Whether a decimal of the given property is given and not positive. */
export const notPositive = (json: JSONObject, property: string): boolean => {
    const value = optionalDecimal(json, property, property);
    return value instanceof Decimal && signOf(value) <= 0;
};

// ---------------------------------------------------------------------------------------------------------------------------
// Parties

/** The name, the description and the data source of a party, as most read them. */
export const named = (json: JSONObject): Checked =>
    i18n(json, 'name') ?? i18n(json, 'description') ?? text(json, 'dataSource', 'data source');

/** The keys of a party as `POIPartyKeys.TryParse` reads them. */
export const keysError = (json: JSONObject): Checked => {
    const keys = readPartyKeys(json);
    return typeof keys === 'string' ? keys : undefined;
};

/** The error of the keys of a party as its constructor checks them, thrown. */
export function keysChecked(json: JSONObject, name: string, signingKeyUsages?: ReadonlySet<string>): void {
    const keys = readPartyKeys(json);
    const error = typeof keys === 'string' ? undefined : checkPartyKeys(keys, name, signingKeyUsages);
    if (error !== undefined) throw thrown(error);
}

/** What the constructor of a party refuses of its data licenses: one given twice, of the given name. */
export function licensesChecked(json: JSONObject, name: string): void {
    const licenses = objectsOf(get(json, 'dataLicenses')).flatMap(
        license => idOf(license, freeId, get(license, '@id') === undefined ? 'id' : '@id') ?? [],
    );
    if (twice([...licenses, ...idsAt(json, 'dataLicenseIds', freeId)]) !== undefined)
        throw thrown(`A data license of ${name} must not be given twice!`, 'DataLicenses');
}
