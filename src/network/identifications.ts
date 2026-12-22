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

import { get, isArray, isObject, type JSONObject, type JSONValue } from '../json/value.ts';
import { ordinalUpper }                                             from './ordinalCasing.ts';
import { trimmed }                                                  from './versionTexts.ts';


// Identifications WWCP_POI keeps unique within the roaming network, not only within their party, as RoamingNetwork.cs checks
// them for every version and after the last change of every change set (`DuplicateGridConnectionPoint`, `DuplicateEnergyMeter`,
// `DuplicateParking`, `DuplicateTransparencySoftware`, `DuplicateConformityCertificate`, `DuplicateNotifiedBodyNumber`, `DuplicateEnergyMeterGroup`,
// `DuplicateProviderGroup`, `DuplicateChargingTariffOffer`, `DuplicateEnergyMeterTemplate`), compared as their C# types
// compare them. One set per kind holds those of every party: within a party a valid version holds each once as well, and a
// group carries the prefix of its own party, so that two parties meet only where a provider and an operator have the same.


const objectsOf = (value: JSONValue | undefined): JSONObject[] =>
    isArray(value) ? value.filter(isObject) : [];

const idOf = (entity: JSONObject): string =>
    typeof entity['@id'] === 'string' ? entity['@id'] : '';

/**
 * What the constructor of the roaming network refuses, as its TryParse names it: an argument of the given parameter, e.g.
 * of its `ConformityAssessmentBodies`.
 */
export const inRoamingNetwork = (error: string, parameter: string): string =>
    `The given JSON representation of a roaming network is invalid: ${error} (Parameter '${parameter}')`;

/** Whether a text is of ASCII characters alone, whose upper case is their simple upper case. */
function isASCII(text: string): boolean {
    for (let index = 0; index < text.length; index++)
        if (text.charCodeAt(index) > 0x7F)
            return false;
    return true;
}

/**
 * A text as `StringComparison.OrdinalIgnoreCase` compares it: every character, a whole code point, by its simple upper
 * case, and none beyond ASCII as one of ASCII - Ä as ä and ᾼ as ᾳ, but ı not as I and ſ not as S (D40).
 */
export const ignoringCase = (text: string): string =>
    isASCII(text) ? text.toUpperCase() : Array.from(text, character =>
        character.charCodeAt(0) < 0x80 ? character.toUpperCase() : ordinalUpper(character)).join('');

/** A text as `StringComparison.Ordinal` compares it. */
const withCase = (text: string): string =>
    text;

/**
 * An identification of a group as `EVSEGroup_Id`, `ChargingStationGroup_Id` and `ChargingPoolGroup_Id` compare it: its prefix
 * as a `ChargingStationOperator_Id`, the one of a provider (`DE-GDF`) as the one of an operator (`DE*GDF`), and its suffix,
 * both without case.
 */
const groupId = (letters: string) => {

    const pattern = new RegExp(`^([A-Za-z]{2})[*-]?([A-Za-z0-9]{3})\\*?${letters}([a-zA-Z0-9_][a-zA-Z0-9_*\\-.€$]{0,49})$`);

    return (text: string): string => {
        const match = pattern.exec(text);
        return match === null
                   ? ignoringCase(text)
                   : `${ignoringCase(match[1] ?? '')}*${ignoringCase(match[2] ?? '')}*${letters}${ignoringCase(match[3] ?? '')}`;
    };

};

/** The first of the given entities whose identification one before has, as the given key compares them. */
function twice(entities: readonly JSONObject[], key: (id: string) => string): JSONObject | undefined {

    const seen = new Set<string>();

    for (const entity of entities) {
        const id = key(idOf(entity));
        if (seen.has(id))
            return entity;
        seen.add(id);
    }

    return undefined;

}

/** The error, when two of the given entities have the same identification: they are unique within the roaming network. */
const givenTwice = (what: string, entities: readonly JSONObject[], key: (id: string) => string): string | undefined => {
    const duplicate = twice(entities, key);
    return duplicate === undefined ? undefined : `The ${what} '${idOf(duplicate)}' must not be given twice in the roaming network!`;
};

/** The children of the given parties in the given array. */
const childrenOf = (parties: readonly JSONObject[], property: string): JSONObject[] =>
    parties.flatMap(party => objectsOf(get(party, property)));

/**
 * The error, when one of the given parties has a child of the given array with the identification of a child of another
 * party, or of itself: a grid connection point, a transparency software release or certificate.
 */
function ofAnother(parties: readonly JSONObject[], property: string, message: (child: string, party: string, other: string) => string): string | undefined {

    const seen = new Map<string, string>();

    for (const party of parties)
        for (const child of objectsOf(get(party, property))) {

            const id    = ignoringCase(idOf(child));
            const other = seen.get(id);

            if (other !== undefined)
                return message(idOf(child), idOf(party), other);

            seen.set(id, idOf(party));

        }

    return undefined;

}

/**
 * Whether the given identification is one of its owner, as `IsIdentifiedUnder` of WWCP_POI checks it (4.1): the
 * identification of the owner, a colon and a name without one, the prefix compared without case, as both are.
 */
export const isIdentifiedUnder = (id: string, ownerId: string): boolean =>
    id.length > ownerId.length + 1 &&
    ignoringCase(id.slice(0, ownerId.length + 1)) === ignoringCase(`${ownerId}:`) &&
    !id.includes(':', ownerId.length + 1);

/**
 * The error, when one of the given parties has a child of the given array not identified as one of it (4.1,
 * `ForeignTransparencySoftware`, `ForeignConformityCertificate`): so no party takes the identification another one gives
 * its child, which others name alone. Both trimmed, as their identifications read them.
 */
function notIdentifiedUnder(parties: readonly JSONObject[], property: string, message: (child: string, party: string) => string): string | undefined {

    for (const party of parties)
        for (const child of objectsOf(get(party, property))) {

            const childId  = trimmed(idOf(child));
            const partyId  = trimmed(idOf(party));

            if (!isIdentifiedUnder(childId, partyId))
                return message(childId, partyId);

        }

    return undefined;

}

/**
 * The energy meters of the given charging station operators and grid operators (`AllEnergyMeters`): of their charging pools,
 * charging stations and EVSEs, and of their grid connection points.
 */
export function energyMetersOf(operators: readonly JSONObject[], gridOperators: readonly JSONObject[]): JSONObject[] {

    const meters: JSONObject[] = [];

    for (const operator of operators)
        for (const pool of objectsOf(get(operator, 'chargingPools'))) {

            meters.push(...objectsOf(get(pool, 'energyMeters')));

            for (const station of objectsOf(get(pool, 'chargingStations'))) {

                meters.push(...objectsOf(get(station, 'energyMeters')));

                for (const evse of objectsOf(get(station, 'EVSEs'))) {
                    const meter = get(evse, 'energyMeter');
                    if (isObject(meter))
                        meters.push(meter);
                }

            }

        }

    for (const gridOperator of gridOperators)
        for (const gridConnectionPoint of objectsOf(get(gridOperator, 'gridConnectionPoints'))) {
            const meter = get(gridConnectionPoint, 'energyMeter');
            if (isObject(meter))
                meters.push(meter);
        }

    return meters;

}

/** The parking entities of parking operators and the parking spaces of charging station operators, unique within the network. */
function duplicateParking(parkingOperators: readonly JSONObject[], operators: readonly JSONObject[]): string | undefined {

    return givenTwice('parking garage',          childrenOf(parkingOperators, 'parkingGarages'),        ignoringCase) ??
           givenTwice('parking space',           [ ...childrenOf(parkingOperators, 'parkingSpaces'),
                                                   ...childrenOf(operators,        'parkingSpaces') ],    ignoringCase) ??
           givenTwice('parking sensor',          childrenOf(parkingOperators, 'parkingSensors'),        ignoringCase) ??
           givenTwice('parking space group',     childrenOf(parkingOperators, 'parkingSpaceGroups'),    ignoringCase) ??
           givenTwice('parking space template',  childrenOf(parkingOperators, 'parkingSpaceTemplates'), ignoringCase) ??
           // Parking products compare with case.
           givenTwice('parking product',         childrenOf(parkingOperators, 'parkingProducts'),       withCase);

}

/**
 * The error, when two conformity assessment bodies have the same number as a notified body (4.1, `DuplicateNotifiedBodyNumber`):
 * a number names one body, as the roaming network operator gives it. Numbers compare with case.
 */
function duplicateNotifiedBodyNumber(bodies: readonly JSONObject[]): string | undefined {

    const seen = new Map<string, string>();

    for (const body of bodies) {

        const number = get(body, 'notifiedBodyNumber');

        if (typeof number !== 'string')
            continue;

        const other = seen.get(number);

        if (other !== undefined)
            return `The notified body number '${number}' of the conformity assessment body '${idOf(body)}' is the one of the conformity assessment body '${other}' already!`;

        seen.set(number, idOf(body));

    }

    return undefined;

}

/**
 * The error, when two calibration laboratories name one accreditation, by its accreditation body and its number, both compared
 * without case (4.1, `DuplicateAccreditation`): an accreditation is one of one laboratory.
 */
function duplicateAccreditation(laboratories: readonly JSONObject[]): string | undefined {

    const seen = new Map<string, string>();

    for (const laboratory of laboratories)
        for (const accreditation of objectsOf(get(laboratory, 'accreditations'))) {

            const body   = get(accreditation, 'accreditationBody');
            const number = get(accreditation, 'number');

            if (typeof body !== 'string' || typeof number !== 'string')
                continue;

            const pair  = `${ignoringCase(body)}\u0000${ignoringCase(number)}`;
            const other = seen.get(pair);

            if (other !== undefined)
                return `The accreditation '${number}' of '${body}' of the calibration laboratory '${idOf(laboratory)}' is one of the calibration laboratory '${other}' already!`;

            seen.set(pair, idOf(laboratory));

        }

    return undefined;

}

/**
 * The error, when the given content names an identification twice that WWCP_POI keeps unique within the roaming network,
 * as WWCP_POI says it of a version, or after the last change of a change set; undefined for none. Of a version, it refuses
 * them as the constructor of the roaming network does, in its order, each as an argument of its parameter, which its
 * TryParse names: "The given JSON representation of a roaming network is invalid: … (Parameter 'GridOperators')". After the
 * last change of a change set, it names them bare, in the order it checks them there (RoamingNetwork.ChangeSets.cs).
 */
export function duplicateIdentification(content: JSONObject, of: 'version' | 'change set', kind?: string): string | undefined {

    const operators              = objectsOf(get(content, 'chargingStationOperators'));
    const providers              = objectsOf(get(content, 'eMobilityProviders'));
    const gridOperators          = objectsOf(get(content, 'gridOperators'));
    const parkingOperators       = objectsOf(get(content, 'parkingOperators'));
    const softwareManufacturers  = objectsOf(get(content, 'transparencySoftwareManufacturers'));
    const bodies                 = objectsOf(get(content, 'conformityAssessmentBodies'));
    const laboratories           = objectsOf(get(content, 'calibrationLaboratories'));

    const meterOwners            = [ ...operators, ...gridOperators ];
    const groupOwners            = [ ...operators, ...providers ];

    const gridConnectionPoint  = (): string | undefined => ofAnother(gridOperators, 'gridConnectionPoints', (point, gridOperator, other) =>
                                      `The grid connection point '${point}' of the grid operator '${gridOperator}' must be unique within the roaming network, but the grid operator '${other}' has it too!`);
    const energyMeter          = (): string | undefined => givenTwice('energy meter', energyMetersOf(operators, gridOperators), ignoringCase);
    const parking              = (): string | undefined => duplicateParking(parkingOperators, operators);
    const foreignRelease       = (): string | undefined => notIdentifiedUnder(softwareManufacturers, 'transparencySoftware', (id, manufacturer) =>
                                      `The transparency software release '${id}' of the manufacturer '${manufacturer}' is not identified as one of it: by '${manufacturer}:' and a name without a colon!`);
    const release              = (): string | undefined => ofAnother(softwareManufacturers, 'transparencySoftware', (id, manufacturer, other) =>
                                      `The transparency software release '${id}' of the manufacturer '${manufacturer}' is one of the manufacturer '${other}' already!`);
    const foreignCertificate   = (): string | undefined => notIdentifiedUnder(bodies, 'certificates', (id, body) =>
                                      `The certificate '${id}' of the conformity assessment body '${body}' is not identified as one of it: by '${body}:' and a name without a colon!`);
    const certificate          = (): string | undefined => ofAnother(bodies, 'certificates', (id, body, other) =>
                                      `The certificate '${id}' of the conformity assessment body '${body}' is one of the conformity assessment body '${other}' already!`);
    const number               = (): string | undefined => duplicateNotifiedBodyNumber(bodies);
    const accreditation        = (): string | undefined => duplicateAccreditation(laboratories);
    const energyMeterGroup     = (): string | undefined => givenTwice('energy meter group',      childrenOf(meterOwners, 'energyMeterGroups'),      ignoringCase);
    const providerGroup        = (): string | undefined => givenTwice('EVSE group',              childrenOf(groupOwners, 'EVSEGroups'),             groupId('EG')) ??
                                                           givenTwice('charging station group',  childrenOf(groupOwners, 'chargingStationGroups'),  groupId('SG')) ??
                                                           givenTwice('charging pool group',     childrenOf(groupOwners, 'chargingPoolGroups'),     groupId('PG'));
    const tariffOffer          = (): string | undefined => givenTwice('charging tariff offer',   childrenOf(groupOwners, 'chargingTariffOffers'),   ignoringCase);
    const energyMeterTemplate  = (): string | undefined => givenTwice('energy meter template',   childrenOf(meterOwners, 'energyMeterTemplates'),   ignoringCase);

    // One kind of them, bare: of a grid connection point, an energy meter, … (`references.ts` orders them).
    const kinds: Readonly<Record<string, () => string | undefined>> = {
        gridConnectionPoint, energyMeter, parking, foreignRelease, release, foreignCertificate, certificate, number, accreditation,
        energyMeterGroup, providerGroup, tariffOffer, energyMeterTemplate,
    };

    if (kind !== undefined)
        return kinds[kind]?.();

    if (of === 'change set')
        return gridConnectionPoint() ?? energyMeter() ?? parking() ?? foreignRelease() ?? release() ?? foreignCertificate() ??
               certificate() ?? number() ?? accreditation() ?? energyMeterGroup() ?? providerGroup() ?? tariffOffer() ?? energyMeterTemplate();

    const ofParameter = (parameter: string, error: string | undefined): string | undefined =>
        error === undefined ? undefined : inRoamingNetwork(error, parameter);

    return ofParameter('GridOperators',                      gridConnectionPoint()) ??
           ofParameter('ChargingStationOperators',           energyMeter()) ??
           ofParameter('ParkingOperators',                   parking()) ??
           ofParameter('EMobilityProviders',                 providerGroup() ?? tariffOffer()) ??
           ofParameter('TransparencySoftwareManufacturers',  foreignRelease() ?? release()) ??
           ofParameter('ConformityAssessmentBodies',         foreignCertificate() ?? certificate() ?? number()) ??
           ofParameter('CalibrationLaboratories',            accreditation()) ??
           ofParameter('ChargingStationOperators',           energyMeterGroup() ?? energyMeterTemplate());

}
