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

import { firstText, timeOf } from '../common.ts';
import { POIError } from '../errors.ts';
import type { ETag } from '../etags.ts';
import { asText, get, isArray, isObject, type JSONObject, type JSONValue } from '../json/value.ts';
import {
    appliesAt,
    offerOf,
    precedes,
    sessionsOverlap,
    timesOverlap,
    timeZoneNamed,
    UTC,
    type Offer,
    type TimeZone,
} from '../network/offers.ts';
import {
    evseGroupId,
    evseId as parseEVSEId,
    freeId,
    idsOf,
    operatorId,
    operatorOf,
    poolGroupId,
    poolId,
    providerId,
    stationGroupId,
    stationId,
    tariffId,
    type Id,
} from '../network/poiJSON.ts';
import { chargingPoolGroup, chargingStationGroup, chargingTariff, chargingTariffOffer, evseGroup } from '../network/reading.ts';
import { knownTimeZone } from '../network/timeZones.ts';
import { givesCompletely, sizeOf } from '../network/tree.ts';
import { trimmed } from '../network/versionTexts.ts';
import { ChargingStationProof } from '../proofs/stationProof.ts';
import type { TrustAnchor } from '../proofs/trustAnchor.ts';
import { TrustContext } from '../proofs/trustContext.ts';

/**
 * The charging tariff offers of a charging station operator and of an optional e-mobility provider at an EVSE, as a verified
 * offer proof gives them (SPECIFICATION.md sections 8.4 and 14.7), as `VerifiedChargingTariffOffers` of WWCP_POI3 gives them.
 */
export interface VerifiedChargingTariffOffers {
    readonly verification: { readonly at: number; readonly validUntil: number };
    readonly roamingNetwork: { readonly id: string; readonly name: string | undefined; readonly description: string | undefined };

    readonly evseId: string;
    readonly chargingStationId: string;
    readonly chargingPoolId: string;
    readonly timeZone: string | undefined;

    readonly operator: JSONObject;
    readonly chargingPool: JSONObject;
    readonly chargingStation: JSONObject;
    readonly evse: JSONObject;
    readonly regularTariffs: readonly JSONObject[];

    readonly providerRequested: string | undefined;
    readonly provider: JSONObject | undefined;

    readonly operatorCoveringOffers: readonly JSONObject[];
    readonly operatorApplicableOffers: readonly JSONObject[];
    readonly providerCoveringOffers: readonly JSONObject[];
    readonly providerApplicableOffer: JSONObject | undefined;
    readonly applicableOffers: readonly JSONObject[];

    readonly exhaustionStatus: 'not-proven';
    readonly sessionEligibility: 'not-proven';

    readonly commitId: string;
    readonly revision: number;
    readonly eTag: ETag;
    readonly attestedBy: readonly string[];
    readonly warnings: readonly string[];
}

export interface VerifyChargingTariffOffersOptions {
    readonly evseId: string;
    readonly eMobilityProviderId?: string;
    readonly at?: number | Date | string;
}

/** The children of a child array on a raw proof node: complete items or `@entity` items of `@leaves`. */
function rawChildren(entity: JSONObject, childArray: string): JSONObject[] {
    const form = get(entity, childArray);
    if (isArray(form)) return form.filter(isObject);
    if (isObject(form) && isArray(get(form, '@leaves')))
        return (get(form, '@leaves') as JSONValue[]).flatMap(leaf =>
            isObject(leaf) && isObject(get(leaf, '@entity')) ? [get(leaf, '@entity') as JSONObject] : [],
        );
    return [];
}

const idText = (entity: JSONObject): string => (typeof get(entity, '@id') === 'string' ? (get(entity, '@id') as string) : '');

/** Validates a top-level party array on the raw proof node (written `@id`, strictly ascending ordinal order, unique prefix). */
function readOrderedParties(
    rawNetwork: JSONObject,
    childArray: string,
    description: string,
    parseWritten: (text: string) => Id | undefined,
): Map<string, JSONObject> {
    const byPrefix = new Map<string, JSONObject>();
    let previousId: string | undefined;

    for (const party of rawChildren(rawNetwork, childArray)) {
        const rawId = idText(party);
        const parsed = parseWritten(rawId);

        if (parsed?.text !== rawId) throw new POIError(`Invalid ${description} identification '${rawId}' in the proof!`);

        if (previousId !== undefined && previousId >= rawId)
            throw new POIError(
                `The ${description}s in the proof must be in strictly ascending ordinal order of their identifications!`,
            );

        if (byPrefix.has(parsed.key)) throw new POIError(`The ${description} '${rawId}' must not be given twice in the proof!`);

        byPrefix.set(parsed.key, party);
        previousId = rawId;
    }

    return byPrefix;
}

interface ParsedGroup {
    readonly id: Id;
    readonly members: ReadonlySet<string>;
}

function readGroups(
    partyJSON: JSONObject,
    childArray: string,
    what: string,
    validate: (json: JSONObject) => string | undefined,
    idParser: (text: string) => Id | undefined,
    membersProp: string,
    memberParser: (text: string) => Id | undefined,
    ownerPrefix: string,
    requireOwnMembers: boolean,
    into: Map<string, ParsedGroup>,
): void {
    let previousText: string | undefined;

    for (const groupJSON of rawChildren(partyJSON, childArray)) {
        const rawId = idText(groupJSON);
        const error = validate(groupJSON);
        const parsed = error === undefined ? idParser(rawId) : undefined;

        if (error !== undefined || parsed?.text !== rawId)
            throw new POIError(`Invalid ${what} '${rawId}' in the proof${error !== undefined ? `: ${error}` : '!'}`);

        if (previousText !== undefined && previousText >= rawId)
            throw new POIError(`The ${what}s in the proof must be in strictly ascending ordinal order of their identifications!`);

        const memberIds = idsOf(get(groupJSON, membersProp), memberParser);

        if (
            operatorOf(parsed) !== ownerPrefix ||
            (requireOwnMembers && memberIds.some(member => operatorOf(member) !== ownerPrefix))
        )
            throw new POIError(`The ${what} '${rawId}' in the proof is invalid for its owner '${idText(partyJSON)}'!`);

        if (into.has(parsed.key)) throw new POIError(`The ${what} '${rawId}' must not be given twice in the proof!`);

        into.set(parsed.key, { id: parsed, members: new Set(memberIds.map(member => member.key)) });
        previousText = rawId;
    }
}

interface ParsedOfferEntry {
    readonly offer: Offer;
    readonly json: JSONObject;
}

function readOffersArray(
    partyJSON: JSONObject,
    childArray: string,
    ownerLabel: string,
    seenOfferKeys: Set<string>,
): ParsedOfferEntry[] {
    const token = get(partyJSON, childArray);

    if (token === undefined) return [];

    if (!isArray(token)) throw new POIError(`The charging tariff offers of ${ownerLabel} must be a JSON array!`);

    if (token.length === 0)
        throw new POIError(`The empty chargingTariffOffers array of ${ownerLabel} must be omitted in written form!`);

    const entries: ParsedOfferEntry[] = [];
    let previousText: string | undefined;

    for (const item of token) {
        if (!isObject(item)) throw new POIError(`Invalid charging tariff offer of ${ownerLabel} in the proof!`);

        const rawId = idText(item);
        const error = chargingTariffOffer(item);
        const parsed = error === undefined ? freeId(rawId) : undefined;

        if (error !== undefined || parsed?.text !== rawId)
            throw new POIError(
                `Invalid charging tariff offer '${rawId}' of ${ownerLabel} in the proof${error !== undefined ? `: ${error}` : '!'}`,
            );

        if (previousText !== undefined && previousText >= rawId)
            throw new POIError(
                `The charging tariff offers of ${ownerLabel} must be in strictly ascending ordinal order of their identifications!`,
            );

        if (seenOfferKeys.has(parsed.key))
            throw new POIError(`The charging tariff offer '${rawId}' must not be given twice in the proof!`);

        seenOfferKeys.add(parsed.key);
        entries.push({ offer: offerOf(item), json: item });
        previousText = rawId;
    }

    return entries;
}

/**
 * Whether the proof's `eMobilityProviders` child array proves that no provider with the given normalized prefix (`CC*PPP`)
 * exists in the roaming network: either complete (absent when empty), or partial with `@leaves` bounding all three canonical
 * spellings `"CC*PPP"`, `"CC-PPP"` and `"CCPPP"` via `@index` `0`, `@size - 1`, or adjacent `i` and `i + 1`.
 */
function provesProviderAbsent(rawNetwork: JSONObject, prefixKey: string): boolean {
    const rawProviders = get(rawNetwork, 'eMobilityProviders');

    if (rawProviders === undefined) return true;

    if (isArray(rawProviders)) {
        if (rawProviders.length === 0) return false;
        return !rawProviders.some(item => isObject(item) && providerId(idText(item))?.key === prefixKey);
    }

    const size = sizeOf(rawNetwork, 'eMobilityProviders');

    if (!isObject(rawProviders) || size === undefined || size === 0 || !isArray(get(rawProviders, '@leaves'))) return false;

    const leaves: Array<{ readonly index: number; readonly id: string }> = [];

    for (const leaf of get(rawProviders, '@leaves') as JSONValue[]) {
        if (!isObject(leaf) || typeof get(leaf, '@index') !== 'number' || !isObject(get(leaf, '@entity'))) return false;
        const index = get(leaf, '@index') as number;
        const id = idText(get(leaf, '@entity') as JSONObject);
        const parsed = providerId(id);
        if (parsed?.text !== id || parsed.key === prefixKey) return false;
        leaves.push({ index, id });
    }

    const cc = prefixKey.slice(0, 2);
    const ppp = prefixKey.slice(3);

    for (const spelling of [`${cc}*${ppp}`, `${cc}-${ppp}`, `${cc}${ppp}`]) {
        const boundedAtStart = leaves.some(leaf => leaf.index === 0 && spelling < leaf.id);
        const boundedAtEnd = leaves.some(leaf => leaf.index === size - 1 && leaf.id < spelling);
        let boundedBetween = false;

        for (let i = 0; i < leaves.length - 1; i++) {
            const left = leaves[i];
            const right = leaves[i + 1];
            if (left === undefined || right === undefined) continue;
            if (left.index + 1 === right.index && left.id < spelling && spelling < right.id) {
                boundedBetween = true;
                break;
            }
        }

        if (!boundedAtStart && !boundedAtEnd && !boundedBetween) return false;
    }

    return true;
}

/**
 * Verifies an offer proof of an EVSE, optionally including an e-mobility provider, against a trust anchor or trust context
 * (SPECIFICATION.md sections 8.4, 8.6 and 14.7).
 */
export function verifyChargingTariffOffers(
    basis: TrustAnchor | TrustContext,
    proof: JSONValue | ChargingStationProof,
    options: VerifyChargingTariffOffersOptions,
): VerifiedChargingTariffOffers {
    const targetEVSE = parseEVSEId(options.evseId);

    if (targetEVSE === undefined) throw new POIError(`Invalid EVSE identification '${options.evseId}'!`);

    const targetProvider = options.eMobilityProviderId === undefined ? undefined : providerId(options.eMobilityProviderId);

    if (options.eMobilityProviderId !== undefined && targetProvider === undefined)
        throw new POIError(`Invalid e-mobility provider identification '${options.eMobilityProviderId}'!`);

    const parsed = proof instanceof ChargingStationProof ? proof : ChargingStationProof.parse(proof);
    const verified = parsed.verify(basis, options.at);
    const at = basis instanceof TrustContext ? basis.evaluatedAt : timeOf(options.at);
    const rawNetwork = parsed.roamingNetwork;
    const attested = verified.attested;
    const shownAnchor = basis instanceof TrustContext ? basis.anchor : basis;

    // 1. Validate parties given in the proof (strictly ascending written @id order).
    const givenOperatorsByPrefix = readOrderedParties(
        rawNetwork,
        'chargingStationOperators',
        'charging station operator',
        operatorId,
    );
    const givenProvidersByPrefix = readOrderedParties(rawNetwork, 'eMobilityProviders', 'e-mobility provider', providerId);

    // 2. Locate the unique proven charging station, pool and EVSE under its operator.
    const targetOperatorPrefix = operatorOf(targetEVSE);
    const matches: Array<{ rawOperator: JSONObject; pool: JSONObject; station: JSONObject; evse: JSONObject }> = [];

    for (const rawOperator of rawChildren(rawNetwork, 'chargingStationOperators')) {
        if (operatorId(idText(rawOperator))?.key !== targetOperatorPrefix) continue;
        for (const pool of rawChildren(rawOperator, 'chargingPools'))
            for (const station of rawChildren(pool, 'chargingStations')) {
                const evses = get(station, 'EVSEs');
                if (!isArray(evses)) continue;
                for (const evse of evses.filter(isObject))
                    if (parseEVSEId(idText(evse))?.key === targetEVSE.key) matches.push({ rawOperator, pool, station, evse });
            }
    }

    const [only] = matches;

    if (only === undefined || matches.length !== 1)
        throw new POIError(
            matches.length === 0
                ? `The proof gives no charging station of the EVSE '${options.evseId}' completely!`
                : `The proof gives more than one charging station of the EVSE '${options.evseId}'!`,
        );

    const { rawOperator, pool: poolJSON, station: stationJSON, evse: evseJSON } = only;
    const actualOperatorText = idText(rawOperator);
    const actualPoolText = idText(poolJSON);
    const actualStationText = idText(stationJSON);
    const actualEVSEText = idText(evseJSON);

    const parsedPoolId = poolId(actualPoolText);
    const parsedStationId = stationId(actualStationText);
    const parsedEVSEId = parseEVSEId(actualEVSEText);

    if (parsedPoolId === undefined || operatorOf(parsedPoolId) !== targetOperatorPrefix)
        throw new POIError(`Invalid charging pool '${actualPoolText}' in the proof!`);

    if (parsedStationId === undefined || operatorOf(parsedStationId) !== targetOperatorPrefix)
        throw new POIError(`Invalid charging station '${actualStationText}' in the proof!`);

    if (parsedEVSEId === undefined) throw new POIError(`Invalid EVSE identification '${actualEVSEText}'!`);

    // 3. Validate pool runtime time zone and regular EVSE tariffs.
    let timeZoneName: string | undefined;
    let timeZone: TimeZone = UTC;

    const rawTimeZone = get(poolJSON, 'timeZone');

    if (rawTimeZone !== undefined) {
        const zoneText = typeof rawTimeZone === 'string' ? trimmed(rawTimeZone) : '';
        if (zoneText === '' || !knownTimeZone(zoneText))
            throw new POIError(
                `The time zone '${typeof rawTimeZone === 'string' ? rawTimeZone : JSON.stringify(rawTimeZone)}' of the charging pool '${actualPoolText}' is no time zone of a region of the IANA time zone database this reader knows!`,
            );
        timeZoneName = zoneText;
        timeZone = timeZoneNamed(zoneText);
    }

    const givenTariffs = rawChildren(rawOperator, 'chargingTariffs');
    const regularTariffs: JSONObject[] = [];
    const tariffIdsToken = get(evseJSON, 'chargingTariffIds');

    if (tariffIdsToken !== undefined) {
        if (!isArray(tariffIdsToken) || tariffIdsToken.some(item => typeof item !== 'string'))
            throw new POIError(`Invalid chargingTariffIds of the EVSE '${actualEVSEText}' in the proof!`);

        for (const idItem of tariffIdsToken as string[]) {
            const wantedTariff = tariffId(idItem);

            if (wantedTariff === undefined)
                throw new POIError(
                    `Invalid charging tariff identification '${idItem}' of the EVSE '${actualEVSEText}' in the proof!`,
                );

            const tariffJSON = givenTariffs.find(item => tariffId(idText(item))?.key === wantedTariff.key);

            if (tariffJSON === undefined)
                throw new POIError(`The charging tariff '${idItem}' of the EVSE '${actualEVSEText}' is not given by the proof!`);

            const tariffError = chargingTariff(tariffJSON);
            const hasElements = isArray(get(tariffJSON, 'elements')) && (get(tariffJSON, 'elements') as JSONValue[]).length > 0;

            if (tariffError !== undefined || typeof get(tariffJSON, 'currency') !== 'string' || !hasElements)
                throw new POIError(
                    `The charging tariff '${idItem}' of the EVSE '${actualEVSEText}' in the proof is invalid: ${tariffError ?? 'an effective charging tariff must have a currency and elements!'}`,
                );

            regularTariffs.push(tariffJSON);
        }
    }

    // 4. Parse and validate all groups given in the proof.
    const evseGroups = new Map<string, ParsedGroup>();
    const stationGroups = new Map<string, ParsedGroup>();
    const poolGroups = new Map<string, ParsedGroup>();

    for (const [prefix, csoJSON] of givenOperatorsByPrefix) {
        readGroups(csoJSON, 'EVSEGroups', 'EVSE group', evseGroup, evseGroupId, 'EVSEIds', parseEVSEId, prefix, true, evseGroups);
        readGroups(
            csoJSON,
            'chargingStationGroups',
            'charging station group',
            chargingStationGroup,
            stationGroupId,
            'chargingStationIds',
            stationId,
            prefix,
            true,
            stationGroups,
        );
        readGroups(
            csoJSON,
            'chargingPoolGroups',
            'charging pool group',
            chargingPoolGroup,
            poolGroupId,
            'chargingPoolIds',
            poolId,
            prefix,
            true,
            poolGroups,
        );
    }

    for (const [prefix, empJSON] of givenProvidersByPrefix) {
        readGroups(
            empJSON,
            'EVSEGroups',
            'EVSE group',
            evseGroup,
            evseGroupId,
            'EVSEIds',
            parseEVSEId,
            prefix,
            false,
            evseGroups,
        );
        readGroups(
            empJSON,
            'chargingStationGroups',
            'charging station group',
            chargingStationGroup,
            stationGroupId,
            'chargingStationIds',
            stationId,
            prefix,
            false,
            stationGroups,
        );
        readGroups(
            empJSON,
            'chargingPoolGroups',
            'charging pool group',
            chargingPoolGroup,
            poolGroupId,
            'chargingPoolIds',
            poolId,
            prefix,
            false,
            poolGroups,
        );
    }

    // 5. Validate operator offers (complete, strong group references, non-overlapping at EVSE).
    if (!givesCompletely(rawOperator, 'chargingTariffOffers'))
        throw new POIError(
            `The proof does not give the charging tariff offers of the operator '${actualOperatorText}' completely!`,
        );

    const seenOfferKeys = new Set<string>();
    const operatorOffers = readOffersArray(
        rawOperator,
        'chargingTariffOffers',
        `the operator '${actualOperatorText}'`,
        seenOfferKeys,
    );

    const operatorOwnEVSEGroups = new Set(rawChildren(rawOperator, 'EVSEGroups').flatMap(g => evseGroupId(idText(g))?.key ?? []));
    const operatorOwnStationGroups = new Set(
        rawChildren(rawOperator, 'chargingStationGroups').flatMap(g => stationGroupId(idText(g))?.key ?? []),
    );
    const operatorOwnPoolGroups = new Set(
        rawChildren(rawOperator, 'chargingPoolGroups').flatMap(g => poolGroupId(idText(g))?.key ?? []),
    );

    for (const { offer, json: offerJSON } of operatorOffers) {
        for (const namedOp of idsOf(get(offerJSON, 'chargingStationOperatorIds'), operatorId))
            if (namedOp.key !== targetOperatorPrefix)
                throw new POIError(
                    `The charging tariff offer '${offer.id}' of the operator '${actualOperatorText}' must not name the operator '${namedOp.text}'!`,
                );

        for (const groupId of idsOf(get(offerJSON, 'EVSEGroupIds'), evseGroupId))
            if (operatorOf(groupId) !== targetOperatorPrefix || !operatorOwnEVSEGroups.has(groupId.key))
                throw new POIError(
                    `The EVSE group '${groupId.text}' of the charging tariff offer '${offer.id}' is not given by the proof!`,
                );

        for (const groupId of idsOf(get(offerJSON, 'chargingStationGroupIds'), stationGroupId))
            if (operatorOf(groupId) !== targetOperatorPrefix || !operatorOwnStationGroups.has(groupId.key))
                throw new POIError(
                    `The charging station group '${groupId.text}' of the charging tariff offer '${offer.id}' is not given by the proof!`,
                );

        for (const groupId of idsOf(get(offerJSON, 'chargingPoolGroupIds'), poolGroupId))
            if (operatorOf(groupId) !== targetOperatorPrefix || !operatorOwnPoolGroups.has(groupId.key))
                throw new POIError(
                    `The charging pool group '${groupId.text}' of the charging tariff offer '${offer.id}' is not given by the proof!`,
                );
    }

    const coversTarget = (offerJSON: JSONObject): boolean =>
        idsOf(get(offerJSON, 'chargingStationOperatorIds'), operatorId).some(op => op.key === targetOperatorPrefix) ||
        idsOf(get(offerJSON, 'EVSEGroupIds'), evseGroupId).some(
            g => evseGroups.get(g.key)?.members.has(parsedEVSEId.key) === true,
        ) ||
        idsOf(get(offerJSON, 'chargingStationGroupIds'), stationGroupId).some(
            g => stationGroups.get(g.key)?.members.has(parsedStationId.key) === true,
        ) ||
        idsOf(get(offerJSON, 'chargingPoolGroupIds'), poolGroupId).some(
            g => poolGroups.get(g.key)?.members.has(parsedPoolId.key) === true,
        );

    const operatorCovering = operatorOffers.filter(entry => coversTarget(entry.json));

    for (let i = 0; i < operatorCovering.length; i++)
        for (let j = i + 1; j < operatorCovering.length; j++) {
            const left = operatorCovering[i];
            const right = operatorCovering[j];
            if (
                left !== undefined &&
                right !== undefined &&
                sessionsOverlap(left.offer, right.offer) &&
                timesOverlap(left.offer, right.offer, timeZone)
            )
                throw new POIError(
                    `The charging tariff offers '${left.offer.id}' and '${right.offer.id}' of the operator '${actualOperatorText}' overlap at the EVSE '${actualEVSEText}'!`,
                );
        }

    const operatorApplicable = operatorCovering.filter(entry => appliesAt(entry.offer, at, timeZone)).map(entry => entry.json);

    // 6. Validate optional requested provider offers, weak group references and absence bounds.
    let rawProvider: JSONObject | undefined;
    let providerCovering: ParsedOfferEntry[] = [];
    let providerApplicableOffer: JSONObject | undefined;

    if (targetProvider !== undefined) {
        rawProvider = givenProvidersByPrefix.get(targetProvider.key);

        if (rawProvider === undefined) {
            if (!provesProviderAbsent(rawNetwork, targetProvider.key))
                throw new POIError(
                    `The proof neither gives the e-mobility provider '${options.eMobilityProviderId ?? targetProvider.text}' nor proves its absence!`,
                );
        } else {
            const actualProviderText = idText(rawProvider);

            if (!givesCompletely(rawProvider, 'chargingTariffOffers'))
                throw new POIError(
                    `The proof does not give the charging tariff offers of the e-mobility provider '${actualProviderText}' completely!`,
                );

            const providerOffers = readOffersArray(
                rawProvider,
                'chargingTariffOffers',
                `the e-mobility provider '${actualProviderText}'`,
                seenOfferKeys,
            );

            const provesGroupAbsent = (prefixKey: string, childArray: string): boolean => {
                if (prefixKey === targetOperatorPrefix && !givesCompletely(rawOperator, childArray)) return false;
                const empOfPrefix = givenProvidersByPrefix.get(prefixKey);
                return empOfPrefix !== undefined
                    ? givesCompletely(empOfPrefix, childArray)
                    : provesProviderAbsent(rawNetwork, prefixKey);
            };

            for (const { offer, json: offerJSON } of providerOffers) {
                if (
                    get(offerJSON, 'sessions') !== undefined ||
                    idsOf(get(offerJSON, 'eMobilityProviderIds'), providerId).length > 0
                )
                    throw new POIError(
                        `The charging tariff offer '${offer.id}' of the e-mobility provider '${actualProviderText}' must name neither sessions nor e-mobility providers!`,
                    );

                for (const groupId of idsOf(get(offerJSON, 'EVSEGroupIds'), evseGroupId))
                    if (!evseGroups.has(groupId.key) && !provesGroupAbsent(operatorOf(groupId), 'EVSEGroups'))
                        throw new POIError(
                            `The proof neither gives the EVSE group '${groupId.text}' of the charging tariff offer '${offer.id}' nor proves its absence!`,
                        );

                for (const groupId of idsOf(get(offerJSON, 'chargingStationGroupIds'), stationGroupId))
                    if (!stationGroups.has(groupId.key) && !provesGroupAbsent(operatorOf(groupId), 'chargingStationGroups'))
                        throw new POIError(
                            `The proof neither gives the charging station group '${groupId.text}' of the charging tariff offer '${offer.id}' nor proves its absence!`,
                        );

                for (const groupId of idsOf(get(offerJSON, 'chargingPoolGroupIds'), poolGroupId))
                    if (!poolGroups.has(groupId.key) && !provesGroupAbsent(operatorOf(groupId), 'chargingPoolGroups'))
                        throw new POIError(
                            `The proof neither gives the charging pool group '${groupId.text}' of the charging tariff offer '${offer.id}' nor proves its absence!`,
                        );
            }

            providerCovering = providerOffers.filter(entry => coversTarget(entry.json));

            let winning: ParsedOfferEntry | undefined;

            for (const candidate of providerCovering)
                if (
                    appliesAt(candidate.offer, at, timeZone) &&
                    (winning === undefined || precedes(candidate.offer, winning.offer))
                )
                    winning = candidate;

            providerApplicableOffer = winning?.json;
        }
    }

    const warnings: string[] = [];

    for (const [kind, shown, proven] of [
        ['name', shownAnchor.name, get(attested, 'name')],
        ['description', shownAnchor.description, get(attested, 'description')],
    ] as const)
        for (const [language, text] of Object.entries(shown))
            if (!isObject(proven) || get(proven, language) !== text)
                warnings.push(
                    `the trust anchor shows the ${kind} '${text}' (${language}), not the one of the network in the proof`,
                );

    const attestedOperator =
        (isArray(get(attested, 'chargingStationOperators'))
            ? (get(attested, 'chargingStationOperators') as JSONValue[]).filter(isObject)
            : []
        ).find(op => idText(op) === actualOperatorText) ?? rawOperator;
    const attestedPool =
        (isArray(get(attestedOperator, 'chargingPools'))
            ? (get(attestedOperator, 'chargingPools') as JSONValue[]).filter(isObject)
            : []
        ).find(p => idText(p) === actualPoolText) ?? poolJSON;
    const attestedStation =
        (isArray(get(attestedPool, 'chargingStations'))
            ? (get(attestedPool, 'chargingStations') as JSONValue[]).filter(isObject)
            : []
        ).find(s => idText(s) === actualStationText) ?? stationJSON;
    const attestedProvider =
        rawProvider === undefined
            ? undefined
            : ((isArray(get(attested, 'eMobilityProviders'))
                  ? (get(attested, 'eMobilityProviders') as JSONValue[]).filter(isObject)
                  : []
              ).find(p => idText(p) === idText(rawProvider)) ?? rawProvider);

    return {
        verification: { at, validUntil: verified.validUntil },
        roamingNetwork: {
            id: asText(attested['@id']),
            name: firstText(get(attested, 'name')),
            description: firstText(get(attested, 'description')),
        },
        evseId: actualEVSEText,
        chargingStationId: actualStationText,
        chargingPoolId: actualPoolText,
        timeZone: timeZoneName,
        operator: attestedOperator,
        chargingPool: attestedPool,
        chargingStation: attestedStation,
        evse: evseJSON,
        regularTariffs,
        providerRequested: targetProvider?.text,
        provider: attestedProvider,
        operatorCoveringOffers: operatorCovering.map(entry => entry.json),
        operatorApplicableOffers: operatorApplicable,
        providerCoveringOffers: providerCovering.map(entry => entry.json),
        providerApplicableOffer,
        applicableOffers:
            providerApplicableOffer === undefined ? operatorApplicable : [...operatorApplicable, providerApplicableOffer],
        exhaustionStatus: 'not-proven',
        sessionEligibility: 'not-proven',
        commitId: parsed.commitId,
        revision: parsed.revision,
        eTag: verified.eTag,
        attestedBy: verified.attestedBy,
        warnings,
    };
}
