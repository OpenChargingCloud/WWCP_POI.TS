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
import { type JSONObject, get, type JSONValue, isObject, isArray, asText } from '../../json/value.ts';
import { invalidInstant, invalidNotifiedTexts, invalidCertificate, invalidBody } from '../certificates.ts';
import { hermodURL } from '../evTaler.ts';
import { ignoringCase } from '../identifications.ts';
import {
    type Checked,
    caught,
    freeId,
    Refused,
    optionalDecimal,
    optionalInteger,
    texts,
    i18n,
    errorOf,
    ids,
    exactText,
    textError,
    url,
    objects,
    flags,
    text,
    nonEmpty,
    withoutTimestamps,
    signOf,
    thrown,
    Thrown,
    raise,
    givenTwice,
    children,
    metadata,
    objectsOf,
    contextOf,
    languagesOf,
    eMailAddressError,
} from '../poiJSON.ts';
import { image, contact } from '../poiValues.ts';
import { trimmed, versionTwice } from '../versionTexts.ts';
import {
    header,
    CURRENT_TYPES,
    imagesAt,
    namesAt,
    named,
    keysError,
    licensesChecked,
    collection,
    keysChecked,
} from './common.ts';

/** A charging station model or an energy meter model, as `ChargingStationModel.TryParse` and `EnergyMeterModel.TryParse` read them. */
const model =
    (meter: boolean) =>
    (json: JSONObject): Checked =>
        caught(meter ? 'an energy meter model' : 'a charging station model', () => {
            const what = meter ? 'energy meter model' : 'charging station model';
            const id = header(json, `${what} identification`, freeId, meter ? 'energyMeterModel' : 'chargingStationModel', what);

            if (id instanceof Refused) return id.error;

            const of = `the ${what} '${id.text}'`;
            const maximum = optionalDecimal(json, meter ? 'maxCurrent' : 'maxPower', meter ? 'maximum current' : 'maximum power');
            const evses = meter ? undefined : optionalInteger(json, 'numberOfEVSEs', 'number of EVSEs');
            const measurands = texts(json, 'measurands', 'measurands');

            const error =
                (get(json, 'manufacturerId') !== undefined
                    ? `The ${what} '${id.text}' is embedded in its manufacturer: it names none!`
                    : undefined) ??
                i18n(json, 'name') ??
                i18n(json, 'description') ??
                errorOf(ids(json, 'hardwareRevisions', 'hardware revision', exactText)) ??
                errorOf(ids(json, 'firmwareVersions', 'firmware version', exactText)) ??
                textError(json, 'productURL', 'product URL', url) ??
                textError(json, 'datasheetURL', 'datasheet URL', url) ??
                objects(json, 'images', 'images', image) ??
                flags(json, 'currentTypes', 'current type', CURRENT_TYPES) ??
                (meter
                    ? (text(json, 'accuracyClass', 'accuracy class') ??
                      errorOf(measurands) ??
                      errorOf(ids(json, 'signatureMethods', 'signature method', nonEmpty)) ??
                      errorOf(maximum))
                    : (errorOf(ids(json, 'connectorTypes', 'connector type', nonEmpty)) ?? errorOf(evses) ?? errorOf(maximum))) ??
                withoutTimestamps(json);

            if (error !== undefined) return error;

            if (maximum instanceof Decimal && signOf(maximum) <= 0)
                throw thrown(
                    `The ${meter ? 'maximum current' : 'maximum power'} of ${of} must be positive!`,
                    meter ? 'MaxCurrent' : 'MaxPower',
                );

            if (typeof evses === 'number' && evses < 1)
                throw thrown(`The number of EVSEs of ${of} must be at least one!`, 'NumberOfEVSEs');

            if (meter) {
                const accuracyClass = get(json, 'accuracyClass');

                if (
                    typeof accuracyClass === 'string' &&
                    (trimmed(accuracyClass) === '' || trimmed(accuracyClass) !== accuracyClass)
                )
                    throw thrown(
                        `The accuracy class of ${of} must not be empty nor begin or end with whitespace!`,
                        'AccuracyClass',
                    );

                const given = measurands instanceof Refused ? [] : measurands;

                if (given.some(measurand => trimmed(measurand) === '' || trimmed(measurand) !== measurand))
                    throw thrown(`A measurand of ${of} must not be empty nor begin or end with whitespace!`, 'Measurands');

                if (new Set(given).size !== given.length)
                    throw thrown(`A measurand of ${of} must not be given twice!`, 'Measurands');
            }

            const versions = versionTwice(json, of);

            if (versions !== undefined) throw new Thrown(versions);

            raise(givenTwice(imagesAt(json), `image of ${of}`));
            raise(
                givenTwice(
                    namesAt(json, meter ? 'signatureMethods' : 'connectorTypes'),
                    `${meter ? 'signature method' : 'connector type'} of ${of}`,
                ),
            );

            return undefined;
        });

/** A charging station manufacturer or an energy meter manufacturer, with its models. */
export const manufacturer =
    (meter: boolean) =>
    (json: JSONObject): Checked =>
        caught(meter ? 'an energy meter manufacturer' : 'a charging station manufacturer', () => {
            const what = meter ? 'energy meter manufacturer' : 'charging station manufacturer';
            const id = header(
                json,
                `${what} identification`,
                freeId,
                meter ? 'energyMeterManufacturer' : 'chargingStationManufacturer',
                what,
            );

            if (id instanceof Refused) return id.error;

            const models = meter ? 'energyMeterModels' : 'chargingStationModels';

            const error =
                named(json) ??
                contact(json) ??
                children(
                    json,
                    models,
                    meter ? 'energyMeterModelIds' : 'chargingStationModelIds',
                    meter ? 'energy meter models' : 'charging station models',
                    model(meter),
                ) ??
                keysError(json) ??
                metadata(json);

            if (error !== undefined) return error;

            const name = `the ${what} '${id.text}'`;

            licensesChecked(json, name);
            collection(objectsOf(get(json, models)), freeId, meter ? 'energy meter model' : 'charging station model', name);
            keysChecked(json, name);

            return undefined;
        });

/** A link of a release or a license (`StrictJSON.Link`): a text of an absolute URL, as `Uri.TryCreate` and Hermod take it. */
function link(json: JSONObject, property: string, label = property): Checked {
    const value = get(json, property);

    if (value === undefined || value === null) return undefined;

    if (typeof value !== 'string') return `${label}: expected a string.`;

    return URL.canParse(trimmed(value)) && /^[A-Za-z][A-Za-z0-9+.-]*:/u.test(trimmed(value)) && hermodURL(value) !== undefined
        ? undefined
        : `${label}: expected an absolute URL.`;
}

/** A text a release requires (`StrictJSON.RequiredText`): a text not empty. */
function requiredText(json: JSONObject, property: string): Checked {
    const value = get(json, property);
    if (value !== undefined && value !== null && typeof value !== 'string') return `${property}: expected a string.`;
    return typeof value === 'string' && trimmed(value) !== '' ? undefined : `${property}: expected a nonempty string.`;
}

const RELEASE_PROPERTIES = [
    '@id',
    '@context',
    'name',
    'version',
    'openSourceLicenses',
    'logo',
    'howToUse',
    'moreInformation',
    'sourceCodeRepository',
    'supportUntil',
    'declarationOfConformity',
    'softwareBillOfMaterials',
];

/** An open source license of a release (`TransparencyJSON.License`). */
function openSourceLicense(license: JSONValue): Checked {
    if (license === null) return 'license: missing license object.';

    if (!isObject(license)) return 'license: expected an object.';

    if (get(license, 'exception') !== undefined) return 'Cannot parse a serializer error document.';

    if (
        get(license, '@context') !== undefined &&
        get(license, '@context') !== 'https://opendata.social/contexts/wwcp+json/openSourceLicenses'
    )
        return "Invalid '@context'.";

    const unknown = Object.keys(license).find(property => !['@id', '@context', 'description', 'URLs'].includes(property));

    if (unknown !== undefined) return `Unknown property '${unknown}'.`;

    const id = get(license, '@id');

    if (id !== undefined && id !== null && typeof id !== 'string') return '@id: expected a string.';

    if (typeof id !== 'string' || trimmed(id) === '') return 'license.@id: invalid or missing license identifier.';

    const description = get(license, 'description');

    if (description !== undefined && description !== null && !isObject(description)) return 'description: expected an object.';

    const urls = get(license, 'URLs');

    if (urls === undefined || urls === null) return undefined;

    if (!isArray(urls)) return 'URLs: expected an array.';

    for (const [index, item] of urls.entries()) {
        const at = `URLs[${String(index)}]: `;
        if (item === null) return `${at}URLs: expected a URL.`;
        const error = link({ url: item }, 'url');
        if (error !== undefined) return `${at}${error}`;
    }

    return undefined;
}

/** A transparency software release as `TransparencySoftware.TryParse` of WWCP_POI2 reads it, strictly: "TransparencySoftware: …". */
function release(json: JSONObject): Checked {
    const error = ((): Checked => {
        const unknown = Object.keys(json).find(property => !RELEASE_PROPERTIES.includes(property));

        if (unknown !== undefined) return `Unknown property '${unknown}'.`;

        if (get(json, '@context') !== undefined && get(json, '@context') !== contextOf('transparencySoftware'))
            return `The JSON-LD context of the transparency software must be '${contextOf('transparencySoftware')}'!`;

        const name = get(json, 'name');
        const licenses = get(json, 'openSourceLicenses');

        const read =
            requiredText(json, '@id') ??
            (!isObject(name) ? 'name: expected a multi-language object.' : undefined) ??
            (languagesOf(name).length === 0 ||
            Object.values(name ?? {}).some(item => typeof item === 'string' && trimmed(item) === '')
                ? 'name: expected a nonempty text in each language.'
                : undefined) ??
            requiredText(json, 'version') ??
            (!isArray(licenses) || licenses.length === 0
                ? 'openSourceLicenses: expected a nonempty array of license objects.'
                : undefined) ??
            (isArray(licenses)
                ? licenses
                      .map((license, index) => {
                          const licenseError = openSourceLicense(license);
                          return licenseError === undefined ? undefined : `openSourceLicenses[${String(index)}]: ${licenseError}`;
                      })
                      .find(found => found !== undefined)
                : undefined) ??
            link(json, 'logo') ??
            link(json, 'howToUse') ??
            link(json, 'moreInformation') ??
            link(json, 'sourceCodeRepository') ??
            invalidInstant(json, 'supportUntil') ??
            link(json, 'declarationOfConformity') ??
            link(json, 'softwareBillOfMaterials');

        if (read !== undefined) return read;

        const licenseIds = objectsOf(licenses).map(license => ignoringCase(trimmed(asText(license['@id']))));

        return new Set(licenseIds).size !== licenseIds.length
            ? "A license must not be given twice. (Parameter 'OpenSourceLicenses')"
            : undefined;
    })();

    return error === undefined ? undefined : `TransparencySoftware: ${error}`;
}

/** A transparency software manufacturer as `TransparencySoftwareManufacturer.TryParse` reads it, with its releases. */
export const softwareManufacturer = (json: JSONObject): Checked =>
    caught('a transparency software manufacturer', () => {
        const id = header(
            json,
            'transparency software manufacturer identification',
            freeId,
            'transparencySoftwareManufacturer',
            'transparency software manufacturer',
        );

        if (id instanceof Refused) return id.error;

        const role = get(json, 'craRole');

        const error =
            named(json) ??
            contact(json) ??
            text(json, 'craRole', 'role under the Cyber Resilience Act') ??
            (typeof role === 'string' && !['manufacturer', 'openSourceSoftwareSteward'].includes(role)
                ? `The role '${role}' under the Cyber Resilience Act must be one of manufacturer, openSourceSoftwareSteward!`
                : undefined) ??
            eMailAddressError(json, 'vulnerabilityContact', 'vulnerability contact') ??
            textError(json, 'vulnerabilityReporting', 'vulnerability reporting URL', url) ??
            textError(json, 'vulnerabilityDisclosurePolicy', 'vulnerability disclosure policy URL', url) ??
            textError(json, 'securityAdvisories', 'security advisories URL', url) ??
            children(json, 'transparencySoftware', 'transparencySoftwareIds', 'transparency software releases', release) ??
            keysError(json) ??
            metadata(json);

        if (error !== undefined) return error;

        const name = `the transparency software manufacturer '${id.text}'`;

        licensesChecked(json, name);
        collection(objectsOf(get(json, 'transparencySoftware')), freeId, 'transparency software release', name);
        keysChecked(json, name);

        return undefined;
    });

/** A conformity assessment body as `ConformityAssessmentBody.TryParse` reads it, with its certificates (`certificates.ts`). */
export const conformityAssessmentBody = (json: JSONObject): Checked =>
    caught('a conformity assessment body', () => {
        const id = header(
            json,
            'conformity assessment body identification',
            freeId,
            'conformityAssessmentBody',
            'conformity assessment body',
        );

        if (id instanceof Refused) return id.error;

        const error =
            named(json) ??
            contact(json) ??
            invalidNotifiedTexts(json) ??
            children(json, 'certificates', 'certificateIds', 'certificates', invalidCertificate) ??
            keysError(json) ??
            metadata(json);

        if (error !== undefined) return error;

        const name = `the conformity assessment body '${id.text}'`;

        licensesChecked(json, name);

        // What its constructor refuses of its number, its legislations and its certificates, in its words already.
        const body = invalidBody(json);

        if (body !== undefined) return body;

        keysChecked(json, name);

        return undefined;
    });
