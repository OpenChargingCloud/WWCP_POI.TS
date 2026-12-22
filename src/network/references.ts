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

import { type JSONObject, get, isObject, asText } from '../json/value.ts';
import { inRoamingNetwork, duplicateIdentification } from './identifications.ts';
import { readPartyKeys } from './partyKeys.ts';
import { operatorId, freeId, providerId, type Id } from './poiJSON.ts';
import { unknownCertificateReference } from './references/certificates.ts';
import { ordinalText, objectsAt, textOf, laterTwice, networkOf, namedBy, type Named } from './references/collections.ts';
import {
    unknownGridConnectionPoint,
    unknownMaintainer,
    unknownChargingStation,
    unknownParkingSpace,
} from './references/locations.ts';
import {
    unknownManufacturer,
    unknownMeterTemplateReference,
    unknownMeterManufacturer,
    contradictedStationModel,
    contradictedMeterModel,
} from './references/models.ts';
import { newProviderOfferOverlap } from './references/offers.ts';
import { type Network, whileChecking } from './references/scope.ts';
import { trimmed } from './versionTexts.ts';

export { invalidGroupOrOffer } from './references/offers.ts';
export { invalidPaymentOption, operatorConstruction, checkOperator } from './references/operator.ts';
export { whileChecking } from './references/scope.ts';

// What WWCP_POI3 refuses of the entities it read as it makes a charging station operator and the roaming network of them:
// what the constructor of a charging station operator refuses of its members, templates, tariffs, groups and offers
// (ChargingStationOperator.cs), as its TryParse names it ("The given JSON representation of a charging station operator is
// invalid: …"); then what the constructor of the roaming network refuses of its parties (RoamingNetwork.cs), each as an
// argument of its parameter, which its TryParse names ("The given JSON representation of a roaming network is invalid: …
// (Parameter 'ChargingStationManufacturers')"): an identification given twice, a reference to a party, a model, a hardware
// revision, a firmware version, a release, a certificate, a grid connection point, a charging station, a parking space or
// a maintainer the network does not have, a station or a meter contradicting its model, a key of two parties. After the
// last change of a change set it names them bare, in the order it checks them there (RoamingNetwork.ChangeSets.cs).

/** `DuplicateKeyAcrossParties`: a key of two parties, in the order of the parties, their signing and identity keys. */
function duplicateKeyAcrossParties(content: JSONObject, network: Network): string | undefined {
    const parties: (readonly [string, string[]])[] = [];
    const operator = get(content, 'operator');

    const keysOf = (party: JSONObject): string[] => {
        const keys = readPartyKeys(party);
        return typeof keys === 'string'
            ? []
            : [
                  ...keys.signingKeys.map(key => key.id).sort(ordinalText),
                  ...keys.identityKeys.map(key => key.id).sort(ordinalText),
              ];
    };

    if (isObject(operator)) {
        const signing = [
            ...new Set(
                objectsAt(operator, 'signingKeyCertificates').flatMap(certificate =>
                    isObject(certificate['signingKey']) && typeof certificate['signingKey']['@id'] === 'string'
                        ? [certificate['signingKey']['@id']]
                        : [],
                ),
            ),
        ].sort(ordinalText);
        const identity = objectsAt(operator, 'identityKeys')
            .flatMap(key => (typeof key['@id'] === 'string' ? [key['@id']] : []))
            .sort(ordinalText);
        parties.push([`the roaming network operator '${trimmed(asText(operator['@id']))}'`, [...signing, ...identity]]);
    }

    for (const [list, type, parser] of [
        [network.operators, 'ChargingStationOperator', operatorId],
        [network.providers, 'EMobilityProvider', freeId],
        [network.gridOperators, 'GridOperator', operatorId],
        [network.parkingOperators, 'ParkingOperator', freeId],
        [network.manufacturers, 'ChargingStationManufacturer', freeId],
        [network.meterManufacturers, 'EnergyMeterManufacturer', freeId],
        [network.softwareManufacturers, 'TransparencySoftwareManufacturer', freeId],
        [network.bodies, 'ConformityAssessmentBody', freeId],
        [network.laboratories, 'CalibrationLaboratory', freeId],
    ] as const)
        for (const party of list)
            parties.push([
                `the ${type} '${type === 'EMobilityProvider' ? textOf(party, providerId) : textOf(party, parser)}'`,
                keysOf(party),
            ]);

    const seen = new Map<string, string>();

    for (const [party, keys] of parties)
        for (const key of keys) {
            const first = seen.get(key);
            if (first !== undefined)
                return `The key '${key}' of ${party} is a key of ${first} as well: a key belongs to one party only!`;
            seen.set(key, party);
        }

    return undefined;
}

/** A collection of the network given twice: "The charging station manufacturer 'X' must not be given twice!". */
const rootTwice = (
    entities: readonly JSONObject[],
    parser: (text: string) => Id | undefined,
    description: string,
): string | undefined => {
    const later = laterTwice(entities, parser);
    return later === undefined
        ? undefined
        : inRoamingNetwork(`The ${description} '${later}' must not be given twice!`, 'Children');
};

/**
 * The error, when the constructor of the roaming network refuses the parties of the given content, as WWCP_POI3 words it of a
 * version, in its order, each as an argument of its parameter, or bare after the last change of a change set, in the order it
 * checks them there; undefined for none. After a change set, a reference the version before the given one resolves names
 * what the change set withdrew while another party still names it.
 */
export const invalidReferences = (content: JSONObject, of: 'version' | 'change set', before?: JSONObject): string | undefined =>
    whileChecking(() => referenceError(content, of, before));

function referenceError(content: JSONObject, of: 'version' | 'change set', before?: JSONObject): string | undefined {
    const network = networkOf(content);
    const named = namedBy(network);

    // As it was before the change set: the parties it resolves the references the change set leaves with.
    const withdrawn = (error: string, unknown: (resolving: Named) => string | undefined): string => {
        if (before === undefined || unknown(named) !== error) return error;
        const previous = namedBy(networkOf(before));
        const certificates = new Map(previous.certificates);
        for (const [key, certificate] of named.certificates) certificates.set(key, certificate);
        return unknown({ ...previous, certificates }) === undefined
            ? `${error.replace(/!+$/u, '')}: the change set withdraws it while it is still named; the party naming it changes first, or both sign one change set!`
            : error;
    };

    if (of === 'change set') {
        const unknownReference = (resolving: Named): string | undefined =>
            unknownManufacturer(network, resolving) ??
            unknownGridConnectionPoint(network, resolving) ??
            unknownMaintainer(network, resolving) ??
            unknownChargingStation(network, resolving) ??
            unknownParkingSpace(network, resolving) ??
            unknownCertificateReference(network, resolving) ??
            unknownMeterTemplateReference(network, resolving) ??
            unknownMeterManufacturer(network, resolving);

        const duplicate = (kind: string): string | undefined => duplicateIdentification(content, 'change set', kind);

        const error =
            unknownManufacturer(network, named) ??
            duplicate('gridConnectionPoint') ??
            unknownGridConnectionPoint(network, named) ??
            unknownMaintainer(network, named) ??
            duplicate('energyMeter') ??
            duplicate('parking') ??
            unknownChargingStation(network, named) ??
            unknownParkingSpace(network, named) ??
            duplicate('foreignRelease') ??
            duplicate('release') ??
            duplicate('foreignCertificate') ??
            duplicate('certificate') ??
            duplicate('number') ??
            duplicate('accreditation') ??
            unknownCertificateReference(network, named) ??
            duplicate('energyMeterGroup') ??
            duplicate('providerGroup') ??
            duplicate('tariffOffer') ??
            newProviderOfferOverlap(network, before) ??
            duplicate('energyMeterTemplate') ??
            unknownMeterTemplateReference(network, named) ??
            unknownMeterManufacturer(network, named);

        if (error !== undefined) return withdrawn(error, unknownReference);

        return contradictedStationModel(network) ?? contradictedMeterModel(network);
    }

    const ofParameter = (parameter: string, error: string | undefined): string | undefined =>
        error === undefined ? undefined : inRoamingNetwork(error, parameter);

    const duplicate = (kind: string): string | undefined => duplicateIdentification(content, 'change set', kind);

    return (
        rootTwice(objectsAt(content, 'chargingStationOperators'), operatorId, 'charging station operator') ??
        rootTwice(objectsAt(content, 'chargingStationManufacturers'), freeId, 'charging station manufacturer') ??
        ofParameter('ChargingStationManufacturers', unknownManufacturer(network, named)) ??
        ofParameter('ChargingStationOperators', contradictedStationModel(network)) ??
        rootTwice(objectsAt(content, 'eMobilityProviders'), providerId, 'e-mobility provider') ??
        rootTwice(objectsAt(content, 'gridOperators'), operatorId, 'grid operator') ??
        ofParameter('GridOperators', duplicate('gridConnectionPoint') ?? unknownGridConnectionPoint(network, named)) ??
        ofParameter('ChargingStationOperators', duplicate('energyMeter')) ??
        rootTwice(objectsAt(content, 'energyMeterManufacturers'), freeId, 'energy meter manufacturer') ??
        rootTwice(objectsAt(content, 'parkingOperators'), freeId, 'parking operator') ??
        ofParameter(
            'ParkingOperators',
            duplicate('parking') ?? unknownChargingStation(network, named) ?? unknownParkingSpace(network, named),
        ) ??
        ofParameter('GridOperators', unknownMaintainer(network, named)) ??
        ofParameter('EMobilityProviders', duplicate('providerGroup') ?? duplicate('tariffOffer')) ??
        rootTwice(objectsAt(content, 'transparencySoftwareManufacturers'), freeId, 'transparency software manufacturer') ??
        ofParameter('TransparencySoftwareManufacturers', duplicate('foreignRelease') ?? duplicate('release')) ??
        rootTwice(objectsAt(content, 'conformityAssessmentBodies'), freeId, 'conformity assessment body') ??
        ofParameter(
            'ConformityAssessmentBodies',
            duplicate('foreignCertificate') ?? duplicate('certificate') ?? duplicate('number'),
        ) ??
        rootTwice(objectsAt(content, 'calibrationLaboratories'), freeId, 'calibration laboratory') ??
        ofParameter('CalibrationLaboratories', duplicate('accreditation')) ??
        ofParameter('TransparencySoftwareManufacturers', unknownCertificateReference(network, named)) ??
        ofParameter(
            'ChargingStationOperators',
            duplicate('energyMeterGroup') ?? duplicate('energyMeterTemplate') ?? unknownMeterTemplateReference(network, named),
        ) ??
        ofParameter('EnergyMeterManufacturers', unknownMeterManufacturer(network, named) ?? contradictedMeterModel(network)) ??
        ofParameter('ChargingStationOperators', duplicateKeyAcrossParties(content, network))
    );
}
