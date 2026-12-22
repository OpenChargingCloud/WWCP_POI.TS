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

import { POIError } from '../../errors.ts';
import { get, asText, type JSONValue, isObject, isArray, type JSONObject } from '../../json/value.ts';
import { POIPublicKey, type KeyUsage, KeyUsages } from '../../keys.ts';
import { ignoringCase } from '../../network/identifications.ts';
import type { RoamingNetwork } from '../../network/roamingNetwork.ts';
import { type Change, entityPropertyName } from '../changeSet.ts';
import {
    NETWORK_ARRAYS,
    PARTIES,
    PROVIDER_GROUP_TYPES,
    EMBEDDED_TYPES,
    PARTY_CHILD_TYPES,
    ENERGY_METER_CHILD_TYPES,
    INFRASTRUCTURE_TYPES,
    operatorIdOf,
    TARIFF_TYPES,
} from './catalog.ts';
import { energyMeterChildOf } from './embedded.ts';
import { objectsOf, embeddedOf } from './entities.ts';
import { partyNamed, partyChildOf } from './parties.ts';

// Owners and their signatures (4.1)
export interface PartyKeys {
    readonly type: string;
    readonly id: string;
    readonly signingKeys: readonly POIPublicKey[];
    readonly identityKeys: readonly POIPublicKey[];
}

export function partiesOf(network: RoamingNetwork): Map<string, PartyKeys> {
    const parties = new Map<string, PartyKeys>();

    for (const [type, property] of Object.entries(NETWORK_ARRAYS))
        if (PARTIES.has(type))
            for (const party of objectsOf(get(network.content, property)))
                parties.set(`${type}:${asText(party['@id'])}`, {
                    type,
                    id: asText(party['@id']),
                    signingKeys: POIPublicKey.parseAll(
                        get(party, 'signingKeys'),
                        `signing keys of the ${type} '${asText(party['@id'])}'`,
                    ),
                    identityKeys: POIPublicKey.parseAll(
                        get(party, 'identityKeys'),
                        `identity keys of the ${type} '${asText(party['@id'])}'`,
                    ),
                });

    return parties;
}

/**
 * Who must sign a change, as the table of section 4.1 says. A party signs with a signing key that may sign the usage, with
 * an identity key, or with either; an identity key of the roaming network operator recovers the keys of every party.
 */
export type OwnerKeys = 'signing' | 'identity' | 'signingOrIdentity';

/**
 * An owner of a change: the roaming network operator, or a party, which the roaming network operator signs in the place of
 * when it has no signing keys (`SignerOf`), unless `inPlace` is false.
 */
export type Owner =
    | { readonly kind: 'rno'; readonly keys: OwnerKeys }
    | {
          readonly kind: 'party';
          readonly type: string;
          readonly id: string;
          readonly usage: KeyUsage;
          readonly keys: OwnerKeys;
          readonly inPlace?: boolean;
      };

/** A party, by its entity type and its identification as the version names it. */
interface PartyRef {
    readonly type: string;
    readonly id: string;
}

/** Whether a signing key names all the usages given (`MaySign`). */
export const mayAll = (key: POIPublicKey, usages: readonly KeyUsage[]): boolean => usages.every(usage => key.maySign(usage));

/** What has a web payment page: a charging station operator, a charging pool, a charging station and their templates. */
const WEB_PAYMENT_PAGES = new Set([
    'ChargingStationOperator',
    'ChargingPool',
    'ChargingStation',
    'ChargingPoolTemplate',
    'ChargingStationTemplate',
]);

/** Whether a property is given, as `JObject` gives it: neither left out nor null. */
const isGiven = (value: JSONValue | undefined): boolean => value !== undefined && value !== null;

/**
 * Whether a change adds a charging pool, a charging station or their templates naming a web payment page, a pool by one of
 * its stations as well (`POIKeyUsages.AddsWebPaymentURL`). A charging station operator is added by the roaming network
 * operator, with its web payment page as with its EV Taler merchant.
 */
function addsWebPaymentURL(change: Change): boolean {
    if (change.kind !== 'Add' || !isObject(change.newValue)) return false;

    const entity = change.newValue;
    const stations = entity['chargingStations'];

    switch (change.entityType) {
        case 'ChargingPool':
            return (
                isGiven(entity['webPaymentURL']) ||
                (isArray(stations) && stations.some(station => isObject(station) && isGiven(station['webPaymentURL'])))
            );
        case 'ChargingStation':
        case 'ChargingPoolTemplate':
        case 'ChargingStationTemplate':
            return isGiven(entity['webPaymentURL']);
        default:
            return false;
    }
}

/**
 * The usages a signing key names, all of them, to sign a change (`POIKeyUsages.Of`), given the usage of what it changes:
 * "payments" for the web payment page of a charging station operator, a pool, a station or their templates, as whoever
 * changes it redirects payments; "payments" besides the usage of what it adds where a change adds a pool, a station or a
 * template naming one.
 */
export const usagesOf = (change: Change, usage: KeyUsage): readonly KeyUsage[] =>
    WEB_PAYMENT_PAGES.has(change.entityType) && entityPropertyName(change) === 'webPaymentURL'
        ? [KeyUsages.Payments]
        : usage !== KeyUsages.Payments && addsWebPaymentURL(change)
          ? [usage, KeyUsages.Payments]
          : [usage];

/**
 * Who owns what the earlier changes of a change set added or removed, as applying them decides (`EarlierChanges`): what
 * they added, the parent of its `Add`; what they removed, alone or with the party embedding it, nobody.
 */
export interface Earlier {
    readonly energyMeterChildren: Map<string, PartyRef>;
    /** Embedded entities (`EMBEDDED_TYPES`, `PROVIDER_GROUP_TYPES`) by their types and keys: their owners, or none. */
    readonly embedded: Map<string, PartyRef | null>;
    /** Grid connection points by their keys: their grid operators and maintainers, or none. */
    readonly gridPoints: Map<string, { readonly gridOperator: PartyRef; readonly maintainer: PartyRef } | null>;
    readonly removedParties: Set<string>;
}

const partyKeyOf = (party: PartyRef): string => `${party.type}:${ignoringCase(party.id)}`;

/** The given party as the version names it: a change may name it in every spelling its identification considers equal (`PartyIdOf`). */
const partyRefOf = (content: JSONObject, type: string, id: string): PartyRef => ({
    type,
    id: asText(partyNamed(content, type, id)?.['@id'] ?? id),
});

/** The given owner of the version, unless an earlier change removed it (`NotRemoved`). */
const notRemoved = (earlier: Earlier, party: PartyRef): PartyRef | null =>
    earlier.removedParties.has(partyKeyOf(party)) ? null : party;

/** The given party removed: nobody owns what it embeds any more (`RemoveParty`). */
function removeParty(earlier: Earlier, party: PartyRef): void {
    earlier.removedParties.add(partyKeyOf(party));

    for (const [key, owner] of earlier.embedded)
        if (owner !== null && partyKeyOf(owner) === partyKeyOf(party)) earlier.embedded.set(key, null);

    for (const [key, point] of earlier.gridPoints)
        if (point !== null && partyKeyOf(point.gridOperator) === partyKeyOf(party)) earlier.gridPoints.set(key, null);
}

/** The party a grid connection point names as its maintainer, if it names one (`POIPartyId.TryParse`). */
function maintainerOf(content: JSONObject, maintainedBy: JSONValue | undefined): PartyRef | undefined {
    return isObject(maintainedBy) &&
        typeof maintainedBy['entityType'] === 'string' &&
        typeof maintainedBy['entityId'] === 'string'
        ? partyRefOf(content, maintainedBy['entityType'], maintainedBy['entityId'])
        : undefined;
}

/**
 * The owners of a change of an entity a party embeds, of which one signs it: the party embedding it, the parent of its
 * `Add`; of a grid connection point its maintainer, and of its maintainer also its grid operator and the identity keys of
 * the roaming network operator. Undefined for a group of a charging station operator.
 */
function embeddedOwnersOf(content: JSONObject, change: Change, index: number, earlier: Earlier): readonly Owner[] | undefined {
    const signer = (party: PartyRef, usage: KeyUsage, inPlace = true): Owner => ({
        kind: 'party',
        type: party.type,
        id: party.id,
        usage,
        keys: 'signing',
        inPlace,
    });

    const providerGroupType = PROVIDER_GROUP_TYPES[change.entityType];
    const type = providerGroupType ?? EMBEDDED_TYPES[change.entityType];

    if (type === undefined) return undefined;

    const id = type.id(change.entityId);

    if (id === undefined) {
        if (providerGroupType !== undefined) return undefined;
        throw new POIError(`Change ${index}: invalid ${change.entityType} identification '${change.entityId}'!`);
    }

    const key = `${change.entityType}:${id.key}`;

    // A grid connection point, by its maintainer: added by the maintainer it names or by its grid operator; taken over or
    // handed on by its grid operator, handed on by its maintainer, or reassigned by the roaming network operator.
    if (change.entityType === 'GridConnectionPoint') {
        if (change.kind === 'Add') {
            if (change.parentEntityType !== 'GridOperator' || change.parentEntityId === undefined)
                throw new POIError(
                    `Change ${index}: adding the ${change.entityType} '${change.entityId}' needs its GridOperator as its parent!`,
                );

            const gridOperator = partyRefOf(content, 'GridOperator', change.parentEntityId);
            const maintainer =
                maintainerOf(content, isObject(change.newValue) ? get(change.newValue, 'maintainedBy') : undefined) ??
                gridOperator;

            earlier.gridPoints.set(key, { gridOperator, maintainer });

            return partyKeyOf(maintainer) === partyKeyOf(gridOperator)
                ? [signer(gridOperator, type.usage)]
                : [signer(maintainer, type.usage), signer(gridOperator, type.usage)];
        }

        let point = earlier.gridPoints.get(key);

        if (!earlier.gridPoints.has(key)) {
            const found = embeddedOf(content, type, change.entityId);
            const gridOperator =
                found === undefined ? null : notRemoved(earlier, partyRefOf(content, 'GridOperator', asText(found.party['@id'])));
            point =
                found === undefined || gridOperator === null
                    ? null
                    : { gridOperator, maintainer: maintainerOf(content, get(found.child, 'maintainedBy')) ?? gridOperator };
        }

        if (point === undefined || point === null)
            throw new POIError(`Change ${index}: the ${change.entityType} '${change.entityId}' belongs to no grid operator!`);

        const { gridOperator, maintainer } = point;
        const ofMaintainer = change.kind !== 'Remove' && entityPropertyName(change) === 'maintainedBy';

        if (change.kind === 'Remove') earlier.gridPoints.set(key, null);
        else if (change.kind === 'RemoveProperty' && change.propertyName === 'maintainedBy')
            earlier.gridPoints.set(key, { gridOperator, maintainer: gridOperator });
        else if (change.kind === 'UpdateProperty' && change.propertyName === 'maintainedBy') {
            const newMaintainer = maintainerOf(content, change.newValue);
            if (newMaintainer !== undefined) earlier.gridPoints.set(key, { gridOperator, maintainer: newMaintainer });
        }

        return ofMaintainer
            ? [
                  signer(gridOperator, type.usage),
                  ...(partyKeyOf(maintainer) === partyKeyOf(gridOperator) ? [] : [signer(maintainer, type.usage, false)]),
                  { kind: 'rno', keys: 'identity' },
              ]
            : [signer(maintainer, type.usage)];
    }

    let owner: PartyRef | null | undefined;

    if (change.kind === 'Add') {
        const parentType = change.parentEntityType;

        if (providerGroupType !== undefined) {
            if (parentType === 'EMobilityProvider' && change.parentEntityId !== undefined)
                owner = partyRefOf(content, parentType, change.parentEntityId);
        } else if (parentType === undefined || type.owners[parentType] === undefined || change.parentEntityId === undefined) {
            const parents =
                Object.keys(type.owners).length > 1 ? Object.keys(type.owners).join(' or ') : Object.keys(type.owners).join('');
            throw new POIError(
                `Change ${index}: adding the ${change.entityType} '${change.entityId}' needs its ${change.entityType === 'ParkingSpace' ? 'ParkingOperator or ChargingStationOperator' : parents} as its parent!`,
            );
        } else owner = partyRefOf(content, parentType, change.parentEntityId);

        if (owner !== undefined) earlier.embedded.set(key, owner);
    } else if (earlier.embedded.has(key)) owner = earlier.embedded.get(key);
    else {
        const found = embeddedOf(content, type, change.entityId);
        if (found !== undefined) owner = notRemoved(earlier, partyRefOf(content, found.partyType, asText(found.party['@id'])));
    }

    if (owner === undefined || owner === null) {
        // No provider has it: a group of the charging station operator of its prefix.
        if (providerGroupType !== undefined) return undefined;

        throw new POIError(
            change.entityType === 'ChargingTariffOffer'
                ? `Change ${index}: the ${change.entityType} '${change.entityId}' belongs to no charging station operator and no e-mobility provider!`
                : change.entityType === 'ParkingSpace'
                  ? `Change ${index}: the ${change.entityType} '${change.entityId}' belongs to no parking operator and no charging station operator!`
                  : `Change ${index}: the ${change.entityType} '${change.entityId}' belongs to no parking operator!`,
        );
    }

    if (change.kind === 'Remove') earlier.embedded.set(key, null);

    return [signer(owner, type.usage, type.inPlace)];
}

export function ownerOf(content: JSONObject, change: Change, index: number, earlier: Earlier): Owner | readonly Owner[] {
    // The roaming network operator: its keys and its quorum by its identity keys, the certificates of its signing keys by
    // either kind, everything else by its signing keys.
    if (change.entityType === 'RoamingNetworkOperator')
        return {
            kind: 'rno',
            keys:
                entityPropertyName(change) === 'signingKeyCertificates'
                    ? 'signingOrIdentity'
                    : ['signingKeys', 'identityKeys', 'minConsensus'].includes(entityPropertyName(change) ?? '')
                      ? 'identity'
                      : 'signing',
        };

    if (change.entityType === 'RoamingNetwork') return { kind: 'rno', keys: 'signing' };

    if (PARTIES.has(change.entityType)) {
        // Removed, nobody owns what it embeds any more.
        if (change.kind === 'Remove') removeParty(earlier, partyRefOf(content, change.entityType, change.entityId));

        if (change.kind === 'Add' || change.kind === 'Remove') return { kind: 'rno', keys: 'signing' };

        // The number of a conformity assessment body as a notified body and the legislations it is notified for are the
        // roaming network operator's, which vets it, also once the body has keys: no body declares itself notified (S32).
        if (
            change.entityType === 'ConformityAssessmentBody' &&
            (entityPropertyName(change) === 'notifiedBodyNumber' || entityPropertyName(change) === 'notifiedFor')
        )
            return { kind: 'rno', keys: 'signing' };

        // The accreditations of a calibration laboratory are the roaming network operator's, which checks them against the
        // register of the accreditation body: no laboratory declares itself accredited.
        if (change.entityType === 'CalibrationLaboratory' && entityPropertyName(change) === 'accreditations')
            return { kind: 'rno', keys: 'signing' };

        // As its keys name it: a change may name it in every spelling its identification considers equal.
        const id = asText(partyNamed(content, change.entityType, change.entityId)?.['@id'] ?? change.entityId);

        // Signing keys are rotated by the signing keys they replace or by an identity key, identity keys only by an
        // identity key; everything else of its own by a signing key for the party, but the EV Taler merchant of a charging
        // station operator, also an element of it, by one that may sign 'payments': whoever changes it redirects the
        // payments of every station (`POIKeyUsages.Of`).
        return {
            kind: 'party',
            type: change.entityType,
            id,
            usage:
                change.entityType === 'ChargingStationOperator' && entityPropertyName(change) === 'evTaler'
                    ? KeyUsages.Payments
                    : KeyUsages.Party,
            keys:
                entityPropertyName(change) === 'signingKeys'
                    ? 'signingOrIdentity'
                    : entityPropertyName(change) === 'identityKeys'
                      ? 'identity'
                      : 'signing',
        };
    }

    // A model of its manufacturer, which every change of it names, a release of its transparency software manufacturer, a
    // certificate of the conformity assessment body issuing it.
    const childType = PARTY_CHILD_TYPES[change.entityType];

    if (childType !== undefined) {
        let party: JSONObject | undefined;

        if (childType.inParent !== undefined) {
            if (change.parentEntityType !== childType.parentType || change.parentEntityId === undefined)
                throw new POIError(
                    `Change ${index}: the ${change.entityType} '${change.entityId}' needs its ${childType.parentType} as its parent!`,
                );
            party = partyNamed(content, childType.parentType, change.parentEntityId);
        } else if (change.kind === 'Add') {
            if (change.parentEntityType !== childType.parentType || change.parentEntityId === undefined)
                throw new POIError(
                    `Change ${index}: adding the ${change.entityType} '${change.entityId}' needs its ${childType.parentType} as its parent!`,
                );
            party = partyNamed(content, childType.parentType, change.parentEntityId);
        } else party = partyChildOf(content, childType, change.entityId)?.party;

        if (party === undefined) throw new POIError(`Change ${index}: the ${change.entityType} '${change.entityId}' is unknown!`);

        return { kind: 'party', type: childType.parentType, id: asText(party['@id']), usage: childType.usage, keys: 'signing' };
    }

    // An energy meter template or group of the charging station operator or grid operator embedding it, or adding it, also
    // by an earlier change of the same change set.
    const energyMeterChild = ENERGY_METER_CHILD_TYPES[change.entityType];

    if (energyMeterChild !== undefined) {
        const key = `${change.entityType}:${ignoringCase(change.entityId)}`;
        let owner: { type: string; id: string } | undefined;

        if (change.kind === 'Add') {
            if (
                (change.parentEntityType !== 'ChargingStationOperator' && change.parentEntityType !== 'GridOperator') ||
                change.parentEntityId === undefined
            )
                throw new POIError(
                    `Change ${index}: adding the ${change.entityType} '${change.entityId}' needs its ChargingStationOperator or GridOperator as its parent!`,
                );
            const party = partyNamed(content, change.parentEntityType, change.parentEntityId);
            owner = { type: change.parentEntityType, id: asText(party?.['@id'] ?? change.parentEntityId) };
            earlier.energyMeterChildren.set(key, owner);
        } else {
            const found = energyMeterChildOf(content, energyMeterChild, change.entityId);
            owner =
                earlier.energyMeterChildren.get(key) ??
                (found === undefined ? undefined : { type: found.partyType, id: asText(found.party['@id']) });
        }

        if (owner === undefined)
            throw new POIError(
                `Change ${index}: the ${change.entityType} '${change.entityId}' belongs to no charging station operator and no grid operator!`,
            );

        return { kind: 'party', type: owner.type, id: owner.id, usage: KeyUsages.Infrastructure, keys: 'signing' };
    }

    // An offer, a group of a provider, a grid connection point or parking data.
    const embeddedOwners = embeddedOwnersOf(content, change, index, earlier);

    if (embeddedOwners !== undefined) return embeddedOwners;

    if (INFRASTRUCTURE_TYPES.has(change.entityType)) {
        // The operator its identification names, whether it exists or not: its signature is missing then.
        const ownerId = operatorIdOf(change.entityType, change.entityId);

        if (ownerId === undefined)
            throw new POIError(
                `Change ${index}: the identification '${change.entityId}' of the ${change.entityType} names no charging station operator!`,
            );

        return {
            kind: 'party',
            type: 'ChargingStationOperator',
            id: ownerId,
            usage: TARIFF_TYPES.has(change.entityType) ? KeyUsages.Tariffs : KeyUsages.Infrastructure,
            keys: 'signing',
        };
    }

    throw new POIError(
        `Change ${index}: changes of ${change.entityType} '${change.entityId}' are not supported by this library yet!`,
    );
}
