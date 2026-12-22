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

import { type JSONObject, get } from '../../json/value.ts';
import { ignoringCase } from '../identifications.ts';
import { type Id, idOf, freeId, stationTemplateId, idsOf } from '../poiJSON.ts';
import { trimmed } from '../versionTexts.ts';
import {
    trimmedAt,
    textsAt,
    type Named,
    textOf,
    isGiven,
    entityOf,
    objectsAt,
    sortedAt,
    ordered,
    versionAt,
} from './collections.ts';
import { allMeters, effectiveStations, allEffectiveMeters } from './effective.ts';
import type { Network } from './scope.ts';

/** What a certificate is for, as it names it (`ConformityCertificate.Subject`). */
const subjectOf = (certificate: JSONObject): string =>
    trimmedAt(certificate, 'chargingStationModel') !== undefined
        ? `the charging station model '${trimmedAt(certificate, 'chargingStationModel') ?? ''}' of '${trimmedAt(certificate, 'chargingStationManufacturerId') ?? ''}'`
        : `the energy meter model '${trimmedAt(certificate, 'energyMeterModel') ?? ''}' of '${trimmedAt(certificate, 'energyMeterManufacturerId') ?? ''}'`;

/** The error of a certificate a model does not have its versions of, by their words. */
function versionsOf(
    versions: JSONObject,
    model: JSONObject,
    message: (description: string, version: string) => string,
): string | undefined {
    for (const [property, description, of] of [
        ['hardwareRevisions', 'hardware revision', 'hardwareRevisions'],
        ['firmwareVersions', 'firmware version', 'firmwareVersions'],
    ] as const)
        for (const version of textsAt(versions, property))
            if (!textsAt(model, of).includes(version)) return message(description, version);
    return undefined;
}

/** `UnknownReferenceOf`: the releases, the model and its versions of a certificate, and of the energy meters it was issued with. */
function unknownReferenceOf(certificate: JSONObject, named: Named): string | undefined {
    const id = textOf(certificate);

    for (const release of [
        ...textsAt(certificate, 'verifiedTransparencySoftwareIds'),
        ...textsAt(certificate, 'compatibleTransparencySoftwareIds'),
    ])
        if (!named.releases.has(ignoringCase(trimmed(release))))
            return `The transparency software release '${trimmed(release)}' of the certificate '${id}' is unknown in the roaming network!`;

    const forStation = isGiven(get(certificate, 'chargingStationModel'));
    const manufacturerProperty = forStation ? 'chargingStationManufacturerId' : 'energyMeterManufacturerId';
    const modelProperty = forStation ? 'chargingStationModel' : 'energyMeterModel';
    const manufacturers = forStation ? named.manufacturers : named.meterManufacturers;
    const kind = forStation ? 'charging station model' : 'energy meter model';

    const manufacturer = entityOf(manufacturers, ignoringCase(trimmedAt(certificate, manufacturerProperty) ?? ''));

    if (manufacturer === undefined)
        return `The manufacturer '${trimmedAt(certificate, manufacturerProperty) ?? ''}' of the certificate '${id}' is unknown in the roaming network!`;

    const model = entityOf(
        objectsAt(manufacturer, forStation ? 'chargingStationModels' : 'energyMeterModels'),
        ignoringCase(trimmedAt(certificate, modelProperty) ?? ''),
    );

    if (model === undefined)
        return `The ${kind} '${trimmedAt(certificate, modelProperty) ?? ''}' of the certificate '${id}' is unknown at its manufacturer '${textOf(manufacturer)}'!`;

    const versionError = versionsOf(
        certificate,
        model,
        (description, version) =>
            `The ${description} '${version}' of the certificate '${id}' is no ${description} of the ${kind} '${textOf(model)}' of '${textOf(manufacturer)}'!`,
    );

    if (versionError !== undefined || !forStation) return versionError;

    for (const meter of objectsAt(certificate, 'energyMeters')) {
        const meterManufacturer = entityOf(named.meterManufacturers, ignoringCase(trimmedAt(meter, 'manufacturerId') ?? ''));

        if (meterManufacturer === undefined)
            return `The energy meter manufacturer '${trimmedAt(meter, 'manufacturerId') ?? ''}' of the certificate '${id}' is unknown in the roaming network!`;

        const meterModel = entityOf(
            objectsAt(meterManufacturer, 'energyMeterModels'),
            ignoringCase(trimmedAt(meter, 'modelId') ?? ''),
        );

        if (meterModel === undefined)
            return `The energy meter model '${trimmedAt(meter, 'modelId') ?? ''}' of the certificate '${id}' is unknown at its manufacturer '${textOf(meterManufacturer)}'!`;

        const meterError = versionsOf(
            meter,
            meterModel,
            (description, version) =>
                `The ${description} '${version}' of the energy meter model '${textOf(meterModel)}' the certificate '${id}' was issued with is no ${description} of the energy meter model '${textOf(meterModel)}' of '${textOf(meterManufacturer)}'!`,
        );

        if (meterError !== undefined) return meterError;
    }

    return undefined;
}

/** `CertificateOf`: a certificate the network has, of the kind of model expected. */
export function certificateOf(
    named: string,
    certificateId: Id,
    ofStationModel: boolean,
    certificates: ReadonlyMap<string, JSONObject>,
): JSONObject | string {
    const certificate = certificates.get(certificateId.key);

    if (certificate === undefined)
        return `The certificate '${certificateId.text}' of ${named} is unknown in the roaming network!`;

    if (isGiven(get(certificate, 'chargingStationModel')) !== ofStationModel)
        return `The certificate '${certificateId.text}' of ${named} is for ${subjectOf(certificate)}, not for a model of ${ofStationModel ? 'charging stations' : 'energy meters'}!`;

    return certificate;
}

/** Whether two optional identifications are one, as their nullable types compare them: none is none only. */
const sameOptional = (left: string | undefined, right: string | undefined): boolean =>
    left === undefined || right === undefined ? left === right : ignoringCase(left) === ignoringCase(right);

/** Whether a certificate covers the given hardware revision and firmware version: both given and named by it. */
const covers = (certificate: JSONObject, hardware: string | undefined, firmware: string | undefined): boolean =>
    hardware !== undefined &&
    firmware !== undefined &&
    textsAt(certificate, 'hardwareRevisions').includes(hardware) &&
    textsAt(certificate, 'firmwareVersions').includes(firmware);

const versionName = (version: string | undefined): string => (version === undefined ? '(none)' : `'${version}'`);

/** `UnknownCertificateReference`, in its phases: certificates, releases of meters, templates and stations, certificates of them. */
export function unknownCertificateReference(network: Network, named: Named): string | undefined {
    for (const certificate of named.certificates.values()) {
        const error = unknownReferenceOf(certificate, named);
        if (error !== undefined) return error;
    }

    const releaseError = (item: JSONObject, what: string): string | undefined => {
        for (const status of objectsAt(item, 'transparencySoftwareStatus')) {
            const release = idOf(status, freeId, 'transparencySoftwareId');
            if (release !== undefined && !named.releases.has(release.key))
                return `The transparency software release '${release.text}' of ${what} is unknown in the roaming network!`;
        }
        return undefined;
    };

    for (const { meter } of allMeters(network)) {
        const error = releaseError(meter, `the energy meter '${textOf(meter)}'`);
        if (error !== undefined) return error;
    }

    const templates = network.operators.flatMap(operator => sortedAt(operator, 'chargingStationTemplates', stationTemplateId));
    const stations = network.operators.flatMap(effectiveStations);

    for (const template of templates) {
        const error = releaseError(template, `the charging station template '${textOf(template, stationTemplateId)}'`);
        if (error !== undefined) return error;
    }

    for (const station of stations) {
        const error = releaseError(station.station, `the charging station '${station.id}'`);
        if (error !== undefined) return error;
    }

    for (const template of templates)
        for (const certificateId of ordered(idsOf(get(template, 'certificateIds'), freeId))) {
            const certificate = certificateOf(
                `the charging station template '${textOf(template, stationTemplateId)}'`,
                certificateId,
                true,
                named.certificates,
            );
            if (typeof certificate === 'string') return certificate;
        }

    for (const station of stations)
        for (const certificateId of ordered(idsOf(get(station.station, 'certificateIds'), freeId))) {
            const certificate = certificateOf(`the charging station '${station.id}'`, certificateId, true, named.certificates);

            if (typeof certificate === 'string') return certificate;

            const certificateText = textOf(certificate);

            if (
                !sameOptional(
                    trimmedAt(certificate, 'chargingStationManufacturerId'),
                    trimmedAt(station.station, 'manufacturerId'),
                ) ||
                !sameOptional(trimmedAt(certificate, 'chargingStationModel'), trimmedAt(station.station, 'modelId'))
            )
                return `The certificate '${certificateText}' of the charging station '${station.id}' is for ${subjectOf(certificate)}, not for the model of the station!`;

            const [hardware, firmware] = [
                versionAt(station.station, 'hardwareRevision'),
                versionAt(station.station, 'firmwareVersion'),
            ];

            if (!covers(certificate, hardware, firmware))
                return `The certificate '${certificateText}' of the charging station '${station.id}' does not cover its hardware revision ${versionName(hardware)} and firmware version ${versionName(firmware)}!`;

            const certified = objectsAt(certificate, 'energyMeters');

            if (certified.length > 0)
                for (const meter of station.meters)
                    if (
                        !certified.some(
                            item =>
                                sameOptional(trimmedAt(item, 'manufacturerId'), trimmedAt(meter, 'manufacturerId')) &&
                                sameOptional(trimmedAt(item, 'modelId'), trimmedAt(meter, 'modelId')) &&
                                covers(item, versionAt(meter, 'hardwareRevision'), versionAt(meter, 'firmwareVersion')),
                        )
                    )
                        return `The energy meter '${textOf(meter)}' of the charging station '${station.id}' is none of the energy meters the certificate '${certificateText}' was issued with!`;
        }

    for (const meter of allEffectiveMeters(network))
        for (const certificateId of ordered(idsOf(get(meter, 'certificateIds'), freeId))) {
            const certificate = certificateOf(`the energy meter '${textOf(meter)}'`, certificateId, false, named.certificates);

            if (typeof certificate === 'string') return certificate;

            const certificateText = textOf(certificate);

            if (
                !sameOptional(trimmedAt(certificate, 'energyMeterManufacturerId'), trimmedAt(meter, 'manufacturerId')) ||
                !sameOptional(trimmedAt(certificate, 'energyMeterModel'), trimmedAt(meter, 'modelId'))
            )
                return `The certificate '${certificateText}' of the energy meter '${textOf(meter)}' is for ${subjectOf(certificate)}, not for the model of the meter!`;

            const [hardware, firmware] = [versionAt(meter, 'hardwareRevision'), versionAt(meter, 'firmwareVersion')];

            if (!covers(certificate, hardware, firmware))
                return `The certificate '${certificateText}' of the energy meter '${textOf(meter)}' does not cover its hardware revision ${versionName(hardware)} and firmware version ${versionName(firmware)}!`;
        }

    return undefined;
}
