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
import { type JSONObject, get } from '../../json/value.ts';
import { ignoringCase } from '../identifications.ts';
import { stationTemplateId, evseId, freeId, idOf, idsOf } from '../poiJSON.ts';
import { trimmed } from '../versionTexts.ts';
import { certificateOf } from './certificates.ts';
import {
    trimmedAt,
    versionAt,
    entityOf,
    objectsAt,
    textOf,
    textsAt,
    type Named,
    sortedAt,
    type Model,
    ordered,
    ordinalText,
} from './collections.ts';
import { effectiveStations, powerOf, allEffectiveMeters } from './effective.ts';
import type { Network } from './scope.ts';

/** The error of a charging station or a charging station template naming a manufacturer, a model, versions the network does not have. */
function unknownStationModel(
    item: JSONObject,
    named: string,
    versions: boolean,
    manufacturers: readonly JSONObject[],
): string | undefined {
    const manufacturerId = trimmedAt(item, 'manufacturerId');
    const modelId = trimmedAt(item, 'modelId');
    const hardware = versions ? versionAt(item, 'hardwareRevision') : undefined;
    const firmware = versions ? versionAt(item, 'firmwareVersion') : undefined;

    if (modelId === undefined && hardware !== undefined)
        return `The hardware revision '${hardware}' of ${named} is named without its model!`;

    if (modelId === undefined && firmware !== undefined)
        return `The firmware version '${firmware}' of ${named} is named without its model!`;

    if (manufacturerId === undefined)
        return modelId === undefined ? undefined : `The model '${modelId}' of ${named} is named without its manufacturer!`;

    const manufacturer = entityOf(manufacturers, ignoringCase(manufacturerId));

    if (manufacturer === undefined) return `The manufacturer '${manufacturerId}' of ${named} is unknown in the roaming network!`;

    if (modelId === undefined) return undefined;

    const model = entityOf(objectsAt(manufacturer, 'chargingStationModels'), ignoringCase(modelId));

    if (model === undefined)
        return `The model '${modelId}' of ${named} is unknown at its manufacturer '${textOf(manufacturer)}'!`;

    if (hardware !== undefined && !textsAt(model, 'hardwareRevisions').includes(hardware))
        return `The hardware revision '${hardware}' of ${named} is no hardware revision of its model '${textOf(model)}' of '${textOf(manufacturer)}'!`;

    if (firmware !== undefined && !textsAt(model, 'firmwareVersions').includes(firmware))
        return `The firmware version '${firmware}' of ${named} is no firmware version of its model '${textOf(model)}' of '${textOf(manufacturer)}'!`;

    return undefined;
}

/** `UnknownManufacturer`: the charging station templates, then the effective charging stations. */
export function unknownManufacturer(network: Network, named: Named): string | undefined {
    for (const operator of network.operators)
        for (const template of sortedAt(operator, 'chargingStationTemplates', stationTemplateId)) {
            const error = unknownStationModel(
                template,
                `the charging station template '${textOf(template, stationTemplateId)}'`,
                trimmedAt(template, 'modelId') !== undefined,
                named.manufacturers,
            );
            if (error !== undefined) return error;
        }

    for (const operator of network.operators)
        for (const station of effectiveStations(operator)) {
            const error = unknownStationModel(station.station, `the charging station '${station.id}'`, true, named.manufacturers);
            if (error !== undefined) return error;
        }

    return undefined;
}

/** The model the given item names of the given manufacturers, where both are known. */
function modelOf(item: JSONObject, manufacturers: readonly JSONObject[], models: string): Model | undefined {
    const manufacturer = entityOf(
        manufacturers,
        trimmedAt(item, 'manufacturerId') === undefined ? undefined : ignoringCase(trimmedAt(item, 'manufacturerId') ?? ''),
    );
    const modelId = trimmedAt(item, 'modelId');
    if (manufacturer === undefined || modelId === undefined) return undefined;
    return { manufacturer, model: entityOf(objectsAt(manufacturer, models), ignoringCase(modelId)) };
}

/** A power in kW, as `Watt.kW` of Styx writes it: the watts divided by 1000, as .NET divides decimals. */
function kW(value: Decimal): string {
    let mantissa = value.mantissa;
    let scale = value.scale + 3;
    while (scale > 0 && mantissa % 10n === 0n && scale > value.scale) {
        mantissa /= 10n;
        scale--;
    }
    return `${new Decimal(mantissa, scale).toString()} kW`;
}

/** `ContradictedChargingStationModel`: a station, or an EVSE of it, of more power than its model. */
export function contradictedStationModel(network: Network): string | undefined {
    for (const operator of network.operators)
        for (const station of effectiveStations(operator)) {
            const found = modelOf(station.station, network.manufacturers, 'chargingStationModels');
            const model = found?.model;
            const rated = model === undefined ? undefined : powerOf(model);

            if (found === undefined || model === undefined || rated === undefined) continue;

            const power = powerOf(station.station);

            if (power !== undefined && power.compareTo(rated) > 0)
                return `The maximum power of the charging station '${station.id}', ${kW(power)}, is above the one of its model '${textOf(model)}' of '${textOf(found.manufacturer)}', ${kW(rated)}!`;

            for (const evse of station.evses) {
                const evsePower = powerOf(evse);
                if (evsePower !== undefined && evsePower.compareTo(rated) > 0)
                    return `The maximum power of the EVSE '${textOf(evse, evseId)}', ${kW(evsePower)}, is above the one of the model '${textOf(model)}' of '${textOf(found.manufacturer)}' of its charging station '${station.id}', ${kW(rated)}!`;
            }
        }

    return undefined;
}

/** `UnknownEnergyMeterModel`: a manufacturer, a model, versions of an energy meter or its template the network does not have. */
function unknownMeterModel(
    item: JSONObject,
    named: string,
    versions: boolean,
    manufacturers: readonly JSONObject[],
): string | undefined {
    const manufacturerId = trimmedAt(item, 'manufacturerId');
    const modelId = trimmedAt(item, 'modelId');
    const hardware = versions ? versionAt(item, 'hardwareRevision') : undefined;
    const firmware = versions ? versionAt(item, 'firmwareVersion') : undefined;

    if (modelId === undefined && hardware !== undefined)
        return `${named} names the hardware revision '${hardware}' without its model!`;

    if (modelId === undefined && firmware !== undefined)
        return `${named} names the firmware version '${firmware}' without its model!`;

    if (manufacturerId === undefined)
        return modelId === undefined ? undefined : `${named} names the model '${modelId}' without its manufacturer!`;

    const manufacturer = entityOf(manufacturers, ignoringCase(manufacturerId));

    if (manufacturer === undefined) return `${named} names the unknown energy meter manufacturer '${manufacturerId}'!`;

    if (modelId === undefined) return undefined;

    const model = entityOf(objectsAt(manufacturer, 'energyMeterModels'), ignoringCase(modelId));

    if (model === undefined)
        return `${named} names the model '${modelId}', unknown at its manufacturer '${textOf(manufacturer)}'!`;

    if (hardware !== undefined && !textsAt(model, 'hardwareRevisions').includes(hardware))
        return `${named} names the hardware revision '${hardware}', no hardware revision of its model '${textOf(model)}' of '${textOf(manufacturer)}'!`;

    if (firmware !== undefined && !textsAt(model, 'firmwareVersions').includes(firmware))
        return `${named} names the firmware version '${firmware}', no firmware version of its model '${textOf(model)}' of '${textOf(manufacturer)}'!`;

    return undefined;
}

/** The energy meter templates of the network: of the operators, then of the grid operators (`AllEnergyMeterTemplates`). */
const allMeterTemplates = (network: Network): JSONObject[] =>
    [...network.operators, ...network.gridOperators].flatMap(party => sortedAt(party, 'energyMeterTemplates', freeId));

/** `UnknownEnergyMeterTemplateReference`: the model, releases and certificates of every energy meter template. */
export function unknownMeterTemplateReference(network: Network, named: Named): string | undefined {
    for (const template of allMeterTemplates(network)) {
        const id = textOf(template);
        const error = unknownMeterModel(
            template,
            `The energy meter template '${id}'`,
            trimmedAt(template, 'modelId') !== undefined,
            named.meterManufacturers,
        );

        if (error !== undefined) return error;

        for (const status of objectsAt(template, 'transparencySoftwareStatus')) {
            const release = idOf(status, freeId, 'transparencySoftwareId');
            if (release !== undefined && !named.releases.has(release.key))
                return `The transparency software release '${release.text}' of the energy meter template '${id}' is unknown in the roaming network!`;
        }

        for (const certificateId of ordered(idsOf(get(template, 'certificateIds'), freeId))) {
            const certificate = certificateOf(`the energy meter template '${id}'`, certificateId, false, named.certificates);
            if (typeof certificate === 'string') return certificate;
        }
    }

    return undefined;
}

/** `UnknownEnergyMeterManufacturer`: the model and versions of every effective energy meter. */
export const unknownMeterManufacturer = (network: Network, named: Named): string | undefined =>
    allEffectiveMeters(network)
        .map(meter => unknownMeterModel(meter, `The energy meter '${textOf(meter)}'`, true, named.meterManufacturers))
        .find(error => error !== undefined);

/** The signature methods of `SignatureMethod`, by their names, as it reads them without case. */
const SIGNATURE_METHODS = [
    'OCMF',
    'EDL40',
    'AlfenCrypt01',
    'AlfenCrypt03',
    'ChargePointCrypt01',
    'EMHCrypt01',
    'MennekesCrypt01',
    'PCDF',
];

const signatureMethod = (text: string): string =>
    SIGNATURE_METHODS.find(name => ignoringCase(name) === ignoringCase(trimmed(text))) ?? trimmed(text);

/** `ContradictedEnergyMeterModel`: an energy meter signing with a method its model does not name. */
export function contradictedMeterModel(network: Network): string | undefined {
    for (const meter of allEffectiveMeters(network)) {
        const found = modelOf(meter, network.meterManufacturers, 'energyMeterModels');
        const model = found?.model;

        if (found === undefined || model === undefined || textsAt(model, 'signatureMethods').length === 0) continue;

        const methods = new Set(textsAt(model, 'signatureMethods').map(method => ignoringCase(signatureMethod(method))));
        const signing = [...new Set(textsAt(meter, 'signatureMethods').map(signatureMethod))]
            .sort(ordinalText)
            .find(method => !methods.has(ignoringCase(method)));

        if (signing !== undefined)
            return `The energy meter '${textOf(meter)}' signs with '${signing}', no signature method of its model '${textOf(model)}' of '${textOf(found.manufacturer)}'!`;
    }

    return undefined;
}
