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

import { isHashAlgorithm } from '../crypto/hash.ts';
import { type JSONObject, get, isArray, isObject, type JSONValue, asText } from '../json/value.ts';
import { hermodURL } from './evTaler.ts';
import { ignoringCase } from './identifications.ts';
import {
    type Checked,
    i18n,
    styxText,
    metadata,
    textError,
    url,
    phoneNumber,
    eMailAddressError,
    children,
    Thrown,
    interpolated,
} from './poiJSON.ts';
import { dataLicenses, addressError } from './poiValues.ts';
import { calibrationLaboratory } from './reading/accreditation.ts';
import { manufacturer, softwareManufacturer, conformityAssessmentBody } from './reading/manufacturers.ts';
import { eMobilityProvider, gridOperator, parkingOperator, chargingStationOperator } from './reading/operators.ts';
import { trimmed } from './versionTexts.ts';

export {
    ACCREDITATION_STANDARDS,
    ACCREDITATION_ITEM_TYPES,
    CALIBRATION_LABORATORY_KEY_USAGES,
    accreditation,
    accreditationPair,
    accreditationOrder,
    calibrationLaboratory,
} from './reading/accreditation.ts';
export { powerSumError } from './reading/infrastructure.ts';
export {
    energyMeter,
    embeddedEnergyMeter,
    energyMeterTemplate,
    evseGroup,
    chargingStationGroup,
    chargingPoolGroup,
    energyMeterTemplates,
    energyMeterGroups,
} from './reading/meters.ts';
export { partyText, sorted, sortedIds } from './reading/operators.ts';
export { parkingSpace } from './reading/parking.ts';
export { tariffElement, chargingTariff, chargingTariffTemplate, chargingTariffOffer } from './reading/tariffs.ts';

// What WWCP_POI3 refuses of a roaming network as it reads it (RoamingNetwork.TryParse and the TryParse of every entity it
// reads), in its order and its words: each entity as it reads it, its identification, its JSON-LD context, its properties
// one by one, then what its constructor refuses of it, named by the entity (`The given JSON representation of an EVSE is
// invalid: …`). What the roaming network refuses of the entities it makes of them, their references, `references.ts`
// tells; what WWCP_POI takes and writes otherwise than the content holds it, `writtenForm.ts`. The ETags of an entity
// within the content WWCP_POI checks as it reads it; the written form refuses them, as the content holds none.

// ---------------------------------------------------------------------------------------------------------------------------
// The roaming network

/** What the roaming network reads of itself before its operator (RoamingNetwork.TryParse): its texts, its metadata, its licenses. */
export const invalidNetworkProperties = (content: JSONObject): Checked =>
    i18n(content, 'name') ??
    i18n(content, 'description') ??
    styxText(content, 'dataSource', 'data source') ??
    metadata(content) ??
    dataLicenses(content);

/**
 * What the roaming network operator reads of itself (RoamingNetworkOperator.TryParse), besides its keys, its key statement
 * and the certificates of its signing keys, which `RoamingNetworkOperator.parse` reads: its texts and its contact, before its
 * keys; its metadata, after them.
 */
export const invalidOperatorTexts = (json: JSONObject): Checked =>
    i18n(json, 'name') ??
    i18n(json, 'description') ??
    styxText(json, 'dataSource', 'data source') ??
    addressError(json, 'address', 'address') ??
    textError(json, 'homepage', 'homepage', url) ??
    textError(json, 'hotline', 'hotline phone number', phoneNumber) ??
    eMailAddressError(json, 'eMailAddress', 'e-mail address') ??
    eMailAddressError(json, 'hotlineEMailAddress', 'hotline e-mail address');

export const invalidOperatorMetadata = (json: JSONObject): Checked => metadata(json);

/**
 * The error, when WWCP_POI3 refuses a party of the given content as it reads it, in its order: the charging station
 * manufacturers, e-mobility providers, grid operators, parking operators, transparency software manufacturers, conformity
 * assessment bodies and energy meter manufacturers, then the charging station operators; undefined for none.
 */
export function invalidReading(content: JSONObject, of: 'version' | 'change set' = 'version'): Checked {
    try {
        const error =
            children(
                content,
                'chargingStationManufacturers',
                'chargingStationManufacturerIds',
                'charging station manufacturers',
                manufacturer(false),
            ) ??
            children(content, 'eMobilityProviders', 'eMobilityProviderIds', 'e-mobility providers', eMobilityProvider) ??
            children(content, 'gridOperators', 'gridOperatorIds', 'grid operators', gridOperator) ??
            children(content, 'parkingOperators', 'parkingOperatorIds', 'parking operators', parkingOperator) ??
            children(
                content,
                'transparencySoftwareManufacturers',
                'transparencySoftwareManufacturerIds',
                'transparency software manufacturers',
                softwareManufacturer,
            ) ??
            children(
                content,
                'conformityAssessmentBodies',
                'conformityAssessmentBodyIds',
                'conformity assessment bodies',
                conformityAssessmentBody,
            ) ??
            children(
                content,
                'calibrationLaboratories',
                'calibrationLaboratoryIds',
                'calibration laboratories',
                calibrationLaboratory,
            ) ??
            children(
                content,
                'energyMeterManufacturers',
                'energyMeterManufacturerIds',
                'energy meter manufacturers',
                manufacturer(true),
            );

        if (error !== undefined) return error;

        if (get(content, 'chargingStationOperatorIds') !== undefined)
            return "Charging station operators given only by their identifications can not be read; they must be given completely as 'chargingStationOperators'!";

        const operators = get(content, 'chargingStationOperators');

        if (operators === undefined) return undefined;

        if (!isArray(operators)) return 'The charging station operators must be a JSON array!';

        for (const operator of operators) {
            if (!isObject(operator)) return 'A charging station operator must be a JSON object!';
            const operatorError = chargingStationOperator(of)(operator);
            if (operatorError !== undefined) return operatorError;
        }

        return undefined;
    } catch (e) {
        if (e instanceof Thrown) return `The given JSON representation of a roaming network is invalid: ${e.message}`;
        throw e;
    }
}

/** How WWCP_POI3 reads a party of each type, as `invalidReading` reads it within a change set. */
const PARTY_READERS: Readonly<Record<string, (json: JSONObject) => Checked>> = {
    ChargingStationManufacturer: manufacturer(false),
    EMobilityProvider: eMobilityProvider,
    GridOperator: gridOperator,
    ParkingOperator: parkingOperator,
    TransparencySoftwareManufacturer: softwareManufacturer,
    ConformityAssessmentBody: conformityAssessmentBody,
    CalibrationLaboratory: calibrationLaboratory,
    EnergyMeterManufacturer: manufacturer(true),
    ChargingStationOperator: chargingStationOperator('change set'),
};

/**
 * The error, when WWCP_POI3 refuses a party of the given type a change of a change set changed, as it reads it again right
 * after the change (`TryApplyRegistryChange`, `TryApplyInfrastructureChange`, …), in the words `invalidReading` names it:
 * a charging station operator without the members of its groups, the groups of its offers and its offers overlapping,
 * which the change set checks after its last change. Undefined for none, also for a type of no party.
 */
export function invalidParty(type: string, json: JSONObject): Checked {
    try {
        return PARTY_READERS[type]?.(json);
    } catch (e) {
        if (e instanceof Thrown) return `The given JSON representation of a roaming network is invalid: ${e.message}`;
        throw e;
    }
}

/**
 * The error, when the given tree hash algorithms of a roaming network are none as `POITreeHashAlgorithms` of WWCP_POI3 reads
 * them, in its words: an array of known algorithms, at least one, none twice.
 */
export function invalidTreeHashAlgorithms(value: JSONValue): Checked {
    if (!isArray(value)) return "The 'treeHashAlgorithms' must be a JSON array of hash algorithms!";

    const unknown = value.find(algorithm => !isHashAlgorithm(algorithm));

    if (unknown !== undefined) return `Unknown tree hash algorithm '${asText(unknown)}': sha256, sha384 or sha512!`;

    if (value.length === 0) return "The 'treeHashAlgorithms' must name at least one hash algorithm!";

    if (new Set(value).size !== value.length) return "The 'treeHashAlgorithms' must not name a hash algorithm twice!";

    return undefined;
}

/** The most URLs a roaming network names, and the most characters of one of them (`POINetworkURLs` of WWCP_POI3). */
export const MAX_NETWORK_URLS = 16;

export const MAX_NETWORK_URL_LENGTH = 512;

/** A text as `Uri.UnescapeDataString` gives it: every escape of UTF-8 it can read, the rest as it is. */
function unescaped(text: string): string {
    try {
        return decodeURIComponent(text);
    } catch {
        return text.replace(/(?:%[0-9A-Fa-f]{2})+/gu, escapes => {
            try {
                return decodeURIComponent(escapes);
            } catch {
                return escapes;
            }
        });
    }
}

/**
 * The error, when the given `urls` of the given roaming network are none as `POINetworkURLs.TryParse` of WWCP_POI3 reads
 * them, in its words and its order (SPECIFICATION.md, section 2): an array of at least one and at most 16 absolute https
 * URLs of this roaming network, ~/RNs/{RN_Id}, each at most 512 characters, without user information, a query, a fragment
 * or a trailing slash, none twice. Read as Hermod reads a URL, trimmed and with the scheme https where it names none; that
 * such a URL is not written as the content holds it, the written form of the content refuses.
 */
export function invalidNetworkURLs(value: JSONValue, roamingNetworkId: string): Checked {
    const network = `the roaming network '${roamingNetworkId}'`;

    if (!isArray(value)) return `The 'urls' of ${network} must be a JSON array of URLs!`;

    if (value.length === 0) return `The 'urls' of ${network} must name at least one URL, or be left out!`;

    if (value.length > MAX_NETWORK_URLS)
        return `The 'urls' of ${network} must name at most ${String(MAX_NETWORK_URLS)} URLs, not ${String(value.length)}!`;

    const urls: string[] = [];

    for (const item of value) {
        const url = typeof item === 'string' ? hermodURL(item) : undefined;

        if (url === undefined) return `The 'urls' of ${network} must name absolute URLs, not '${interpolated(item)}'!`;

        urls.push(url.text);
    }

    if (new Set(urls).size !== urls.length) return `The 'urls' of ${network} must not name a URL twice!`;

    for (const text of urls) {
        if (text.length > MAX_NETWORK_URL_LENGTH)
            return `A URL of ${network} has ${String(text.length)} characters, more than ${String(MAX_NETWORK_URL_LENGTH)}!`;

        const schemeEnd = text.indexOf('://');

        if (text.slice(0, schemeEnd).toLowerCase() !== 'https') return `The URL '${text}' of ${network} is no https URL!`;

        // As WWCP_POI3 looks for user information: in what follows the scheme, up to the first slash.
        const afterScheme = text.slice(schemeEnd + 3);
        const slash = afterScheme.indexOf('/');

        if ((slash >= 0 ? afterScheme.slice(0, slash) : afterScheme).includes('@'))
            return `The URL '${text}' of ${network} must not name user information!`;

        // Its path as Hermod reads it: without the fragment and the query, '/' for none, two slashes in a row as one.
        const fragmentAt = afterScheme.indexOf('#');
        const noFragment = fragmentAt >= 0 ? afterScheme.slice(0, fragmentAt) : afterScheme;
        const queryAt = noFragment.indexOf('?');
        const noQuery = queryAt >= 0 ? noFragment.slice(0, queryAt) : noFragment;
        const pathAt = noQuery.indexOf('/');
        const path = pathAt >= 0 ? trimmed(noQuery.slice(pathAt)).replaceAll('//', '/') : '/';
        const segments = path.split('/');
        const urlNetworkId = trimmed(unescaped(segments[segments.length - 1] ?? ''));

        if (
            fragmentAt >= 0 ||
            queryAt >= 0 ||
            path.endsWith('/') ||
            segments.length < 2 ||
            segments[segments.length - 2] !== 'RNs' ||
            urlNetworkId === ''
        )
            return `The URL '${text}' of ${network} is not the one of a roaming network, ~/RNs/{RN_Id}, without a query, a fragment or a trailing slash!`;

        if (ignoringCase(urlNetworkId) !== ignoringCase(trimmed(roamingNetworkId)))
            return `The URL '${text}' of ${network} is one of the roaming network '${urlNetworkId}'!`;
    }

    return undefined;
}
