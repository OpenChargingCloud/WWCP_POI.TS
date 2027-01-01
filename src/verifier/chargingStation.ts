/*
 * Copyright (c) 2014-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

import { currentBudget } from '../verificationBudget.ts';
import { traced, type VerificationTrace } from '../verificationTrace.ts';
import { firstText, timeOf } from '../common.ts';
import { asText, get, isArray, isObject, type JSONObject, type JSONValue } from '../json/value.ts';
import type { ETag } from '../etags.ts';
import { POIPublicKey } from '../keys.ts';
import { ChargingStationProof, type VerifiedProof } from '../proofs/stationProof.ts';
import { PriceStatement, priceStatementChainOf, verifyPriceStatementChain } from '../proofs/priceStatement.ts';
import { StatusStatement, statusStatementChainOf, verifyStatusStatementChain } from '../proofs/statusStatement.ts';
import { TrustContext } from '../proofs/trustContext.ts';
import type { TrustAnchor } from '../proofs/trustAnchor.ts';
import { POIError } from '../errors.ts';

/** A charging station as a verified proof gives it: everything here is attested by the roaming network operator. */
export interface VerifiedChargingStation {
    /** Evaluation time and conservative freshness bound of the counted root attestations. */
    readonly verification: { readonly at: number; readonly validUntil: number };

    readonly roamingNetwork: { readonly id: string; readonly name: string | undefined; readonly description: string | undefined };
    /** The charging station operator, as its skeleton: its own properties and keys, its child arrays as far as given. */
    readonly operator: JSONObject;
    /** The charging pool of the station, as its skeleton. */
    readonly chargingPool: JSONObject;
    /** The charging station as it is at runtime (9.2): with the properties of its templates, and its effective EVSEs. */
    readonly chargingStation: JSONObject;
    readonly evses: readonly JSONObject[];
    /** The charging tariffs each EVSE takes, by the identification of the EVSE, as the proof gives them. */
    readonly tariffs: ReadonlyMap<string, readonly JSONObject[]>;
    /** The signing keys of the operator, which sign its price statements. */
    readonly operatorSigningKeys: readonly POIPublicKey[];
    /** The manufacturer the station names, with the model it names, as the proof gives them. */
    readonly manufacturer: Manufactured | undefined;
    /** The energy meters of the station and its EVSEs, with their public keys, for transparency software; the station names its own, where it signs measurements itself. */
    readonly energyMeters: readonly JSONObject[];
    /** The manufacturer and the model each energy meter names, as the proof gives them, by the identification of the meter. */
    readonly energyMeterModels: ReadonlyMap<string, Manufactured>;
    /** The certificates the station and its energy meters name, each for a model, as the proof gives them. */
    readonly certificates: readonly NamedCertificate[];
    /**
     * Who checks the measurements: the transparency software the station, where it signs measurements itself, and each
     * energy meter name, with the certificates proving it, as the proof gives them.
     */
    readonly transparencySoftware: readonly NamedTransparencySoftware[];

    /** The roaming network with what the verified proof gives completely; pruned child arrays stay pruned objects. */
    readonly attested: JSONObject;
    readonly commitId: string;
    readonly revision: number;
    readonly eTag: ETag;
    readonly attestedBy: readonly string[];
    /** Where the trust anchor names the network otherwise than the proof, and other things worth telling. */
    readonly warnings: readonly string[];
}

/**
 * The manufacturer a charging station or an energy meter names by its `manufacturerId`, and the model it names by its
 * `modelId`, unique within its manufacturer: as the manufacturer states it, attested with the station.
 */
export interface Manufactured {
    /** The manufacturer, as its skeleton: its own properties and keys. */
    readonly manufacturer: JSONObject;
    /** The model, e.g. its hardware revisions, firmware versions and ratings; none where the station or meter names none, or the proof gives none. */
    readonly model: JSONObject | undefined;
}

/**
 * A certificate the charging station or one of its energy meters names (`certificateIds`), as the proof of the station
 * gives it in the skeleton of the conformity assessment body issuing it (example A13): for a model of charging stations or
 * of energy meters, in the hardware revisions and firmware versions it covers, naming its components, the transparency
 * software releases it verifies or finds compatible and, of a station model, the energy meters it was issued with. POI
 * proves who states it, not that it is true.
 */
export interface NamedCertificate {
    /** What names it: the station or one of its energy meters. */
    readonly namedBy: { readonly entityType: 'ChargingStation' | 'EnergyMeter'; readonly entityId: string };
    readonly certificate: JSONObject;
    /** The conformity assessment body that issued it, as its skeleton. */
    readonly body: JSONObject;
    /**
     * Who states it: the body itself, or the roaming network operator in place of a body without signing keys, as the
     * certificate says by its `statedBy` (4.1, csharp-review 15), also once the body has keys.
     */
    readonly statedBy: 'ConformityAssessmentBody' | 'RoamingNetworkOperator';
    /**
     * Whether it is for the model of what names it, with its manufacturer, in the hardware revision and the firmware version
     * it names (csharp-review 16 and 17): a certificate of a charging station model for the station, one of an
     * energy meter model for the meter.
     */
    readonly forThisModel: boolean;
}

/**
 * A transparency software an energy meter or the charging station names (`transparencySoftwareStatus`), as the proof of
 * the station gives it (example A13): the release in the skeleton of its transparency software manufacturer, with its
 * legal status for the measurements of what names it, which names no certificate: the certificates of what names it and,
 * for a meter, of its station naming the release among their components prove it. A station names releases where it signs
 * measurements itself, with its own public keys. POI proves who states them, not that they are true.
 */
export interface NamedTransparencySoftware {
    /** What names it: the station or one of its energy meters. */
    readonly namedBy: { readonly entityType: 'ChargingStation' | 'EnergyMeter'; readonly entityId: string };
    /** The legal status the measurements are checked under, e.g. `germanCalibrationLaw`. */
    readonly legalStatus: string | undefined;
    /** The release, as its manufacturer states it: name, version, licenses, support period, declaration of conformity, bill of materials. */
    readonly release: JSONObject;
    /** Its manufacturer, as its skeleton: its own properties, e.g. its role under the CRA and where vulnerabilities are reported. */
    readonly manufacturer: JSONObject;
    /** The certificates of what names it and, for a meter, of its station naming the release, verified or compatible, among their components. */
    readonly certificates: readonly NamedCertificate[];
}

const STATION_BASIS = new WeakMap<VerifiedChargingStation, TrustAnchor | TrustContext>();

/** Internal. How far a price or status statement may lie beyond the one before, as a server takes it (12.2, 12.6; `MaxPriceStatementSequenceGap`, `MaxStatusStatementSequenceGap`). */
export const MAX_STATEMENT_SEQUENCE_GAP = 1_000_000;

/** Internal accessor returning the trust anchor or trust context that verified `station`. */
export function stationBasisOf(station: VerifiedChargingStation): TrustAnchor | TrustContext | undefined {
    return STATION_BASIS.get(station);
}

const objects = (value: JSONValue | undefined): JSONObject[] => (isArray(value) ? value.filter(isObject) : []);

const textOf = (object: JSONObject, property: string): string | undefined =>
    typeof get(object, property) === 'string' ? (get(object, property) as string) : undefined;

const skeletonOf = (party: JSONObject, children: string): JSONObject => {
    const { [children]: _, ...own } = party;
    return own;
};

/**
 * The manufacturer what is given names, with the model it names, from the manufacturers the proof gives in the given
 * array of the roaming network: a charging station manufacturer or an energy meter manufacturer.
 */
function manufacturedAs(
    attested: JSONObject,
    named: JSONObject,
    what: string,
    manufacturers: string,
    models: string,
    warnings: string[],
): Manufactured | undefined {
    const manufacturerId = textOf(named, 'manufacturerId');
    const modelId = textOf(named, 'modelId');

    if (manufacturerId === undefined) return undefined;

    const manufacturer = objects(get(attested, manufacturers)).find(item => item['@id'] === manufacturerId);

    if (manufacturer === undefined) {
        warnings.push(`the manufacturer '${manufacturerId}' of ${what} is not given by the proof`);
        return undefined;
    }

    const model = modelId === undefined ? undefined : objects(get(manufacturer, models)).find(item => item['@id'] === modelId);

    if (modelId !== undefined && model === undefined)
        warnings.push(`the model '${modelId}' of ${what} is not given by the proof`);

    return { manufacturer: skeletonOf(manufacturer, models), model };
}

const texts = (value: JSONValue | undefined): string[] =>
    isArray(value) ? value.filter((text): text is string => typeof text === 'string') : [];

/**
 * The certificates the station and its energy meters name, from those the proof gives: each compared with the model, the
 * hardware revision and the firmware version of what names it.
 */
function certificatesOf(
    attested: JSONObject,
    station: JSONObject,
    energyMeters: readonly JSONObject[],
    warnings: string[],
): NamedCertificate[] {
    const given = objects(get(attested, 'conformityAssessmentBodies')).flatMap(body =>
        objects(get(body, 'certificates')).map(certificate => ({ certificate, body })),
    );

    const named = [
        {
            entity: station,
            entityType: 'ChargingStation' as const,
            model: 'chargingStationModel',
            manufacturer: 'chargingStationManufacturerId',
        },
        ...energyMeters.map(meter => ({
            entity: meter,
            entityType: 'EnergyMeter' as const,
            model: 'energyMeterModel',
            manufacturer: 'energyMeterManufacturerId',
        })),
    ];

    const result: NamedCertificate[] = [];

    for (const { entity, entityType, model, manufacturer } of named)
        for (const certificateId of texts(get(entity, 'certificateIds'))) {
            const entityId = asText(entity['@id']);
            const found = given.find(item => item.certificate['@id'] === certificateId);

            if (found === undefined) {
                warnings.push(
                    `the certificate '${certificateId}' of the ${entityType === 'ChargingStation' ? 'charging station' : 'energy meter'} '${entityId}' is not given by the proof`,
                );
                continue;
            }

            const { certificate, body } = found;

            result.push({
                namedBy: { entityType, entityId },
                certificate,
                body: skeletonOf(body, 'certificates'),
                statedBy:
                    get(certificate, 'statedBy') === 'roamingNetworkOperator'
                        ? 'RoamingNetworkOperator'
                        : 'ConformityAssessmentBody',
                forThisModel:
                    textOf(certificate, model) !== undefined &&
                    textOf(certificate, model) === textOf(entity, 'modelId') &&
                    textOf(certificate, manufacturer) === textOf(entity, 'manufacturerId') &&
                    texts(get(certificate, 'hardwareRevisions')).includes(textOf(entity, 'hardwareRevision') ?? '') &&
                    texts(get(certificate, 'firmwareVersions')).includes(textOf(entity, 'firmwareVersion') ?? ''),
            });
        }

    return result;
}

/**
 * The transparency software the station and the given energy meters name, from the releases the proof gives, with the
 * certificates of what names it and, for a meter, of the station naming each among their components.
 */
function transparencySoftwareOf(
    attested: JSONObject,
    station: JSONObject,
    energyMeters: readonly JSONObject[],
    certificates: readonly NamedCertificate[],
    warnings: string[],
): NamedTransparencySoftware[] {
    const releases = objects(get(attested, 'transparencySoftwareManufacturers')).flatMap(manufacturer =>
        objects(get(manufacturer, 'transparencySoftware')).map(release => ({ release, manufacturer })),
    );

    const stationId = asText(station['@id']);
    const named = [
        { entity: station, entityType: 'ChargingStation' as const, what: 'charging station' },
        ...energyMeters.map(meter => ({ entity: meter, entityType: 'EnergyMeter' as const, what: 'energy meter' })),
    ];

    const result: NamedTransparencySoftware[] = [];

    for (const { entity, entityType, what } of named)
        for (const assignment of objects(get(entity, 'transparencySoftwareStatus'))) {
            const entityId = asText(entity['@id']);
            const releaseId = textOf(assignment, 'transparencySoftwareId');
            const release = releases.find(item => item.release['@id'] === releaseId);

            if (release === undefined) {
                warnings.push(
                    `the transparency software '${releaseId ?? ''}' of the ${what} '${entityId}' is not given by the proof`,
                );
                continue;
            }

            result.push({
                namedBy: { entityType, entityId },
                legalStatus: textOf(assignment, 'legalStatus'),
                release: release.release,
                manufacturer: skeletonOf(release.manufacturer, 'transparencySoftware'),
                certificates: certificates.filter(
                    ({ namedBy, certificate }) =>
                        (namedBy.entityId === entityId ||
                            (namedBy.entityType === 'ChargingStation' && namedBy.entityId === stationId)) &&
                        [
                            ...texts(get(certificate, 'verifiedTransparencySoftwareIds')),
                            ...texts(get(certificate, 'compatibleTransparencySoftwareIds')),
                        ].includes(releaseId ?? ''),
                ),
            });
        }

    return result;
}

/**
 * Verifies the proof of a charging station against a trust anchor (SPECIFICATION.md sections 8.4 to 8.6) and returns what
 * it attests: the roaming network, the operator, the pool, the station with its EVSEs as they are at runtime, the charging
 * tariffs they take, and the signing keys of the operator. With `chargingStationId` or `evseId`, the proof must give that
 * station, or the station of that EVSE.
 */
export function verifyChargingStation(
    anchor: TrustAnchor | TrustContext,
    proof: JSONValue | ChargingStationProof,
    options: { at?: number | Date | string; chargingStationId?: string; evseId?: string } = {},
    trace?: VerificationTrace,
): VerifiedChargingStation {
    return verifyStationWithProof(anchor, proof, options, trace).station;
}

interface StationWithProof {
    readonly station: VerifiedChargingStation;
    readonly verified: VerifiedProof;
}

/** Internal. Keep the exact attestations counted for this station and evaluation time. */
export function verifyStationWithProof(
    anchor: TrustAnchor | TrustContext,
    proof: JSONValue | ChargingStationProof,
    options: { at?: number | Date | string; chargingStationId?: string; evseId?: string },
    trace?: VerificationTrace,
): StationWithProof {
    return traced(
        trace,
        'station.verify',
        () => selectStation(anchor, proof, options, trace),
        ({ station }) => ({ commitId: station.commitId, evaluatedAt: station.verification.at }),
    );
}

function selectStation(
    anchor: TrustAnchor | TrustContext,
    proof: JSONValue | ChargingStationProof,
    options: { at?: number | Date | string; chargingStationId?: string; evseId?: string },
    trace?: VerificationTrace,
): StationWithProof {
    const parsed = proof instanceof ChargingStationProof ? proof : ChargingStationProof.parse(proof);
    const verified = parsed.verify(anchor, options.at, trace);
    const attested = verified.attested;
    const warnings: string[] = [];
    const shownAnchor = anchor instanceof TrustContext ? anchor.anchor : anchor;

    // The station the proof gives completely: below a given operator and pool.
    const found: Array<{ operator: JSONObject; pool: JSONObject; station: JSONObject }> = [];

    for (const operator of objects(get(attested, 'chargingStationOperators')))
        for (const pool of objects(get(operator, 'chargingPools')))
            for (const station of objects(get(pool, 'chargingStations')))
                if (isArray(get(station, 'EVSEs'))) found.push({ operator, pool, station });

    const match = found.filter(
        ({ station }) =>
            (options.chargingStationId === undefined || station['@id'] === options.chargingStationId) &&
            (options.evseId === undefined || objects(get(station, 'EVSEs')).some(evse => evse['@id'] === options.evseId)),
    );

    const [only] = match;

    if (only === undefined || match.length !== 1)
        throw new POIError(
            match.length === 0
                ? `The proof gives no charging station${options.chargingStationId !== undefined ? ` '${options.chargingStationId}'` : ''}${options.evseId !== undefined ? ` of the EVSE '${options.evseId}'` : ''} completely!`
                : 'The proof gives more than one charging station: name the one to show!',
            { code: 'STATION_SELECTION_INVALID' },
        );

    const { operator, pool, station } = only;
    const evses = objects(get(station, 'EVSEs'));
    const tariffs = new Map<string, JSONObject[]>();
    const given = objects(get(operator, 'chargingTariffs'));

    for (const evse of evses) {
        const ids = isArray(get(evse, 'chargingTariffIds'))
            ? (get(evse, 'chargingTariffIds') as JSONValue[]).filter((id): id is string => typeof id === 'string')
            : [];
        const taken: JSONObject[] = [];

        for (const id of ids) {
            const tariff = given.find(item => item['@id'] === id);
            if (tariff === undefined)
                warnings.push(`the charging tariff '${id}' of the EVSE '${asText(evse['@id'])}' is not given by the proof`);
            else taken.push(tariff);
        }

        tariffs.set(asText(evse['@id']), taken);
    }

    const energyMeters = [
        ...objects(get(station, 'energyMeters')),
        ...evses.map(evse => get(evse, 'energyMeter')).filter(isObject),
    ];

    const manufacturer = manufacturedAs(
        attested,
        station,
        `the charging station '${asText(station['@id'])}'`,
        'chargingStationManufacturers',
        'chargingStationModels',
        warnings,
    );
    const energyMeterModels = new Map<string, Manufactured>();

    for (const meter of energyMeters) {
        const manufactured = manufacturedAs(
            attested,
            meter,
            `the energy meter '${asText(meter['@id'])}'`,
            'energyMeterManufacturers',
            'energyMeterModels',
            warnings,
        );
        if (manufactured !== undefined) energyMeterModels.set(asText(meter['@id']), manufactured);
    }

    const certificates = certificatesOf(attested, station, energyMeters, warnings);

    for (const [kind, shown, proven] of [
        ['name', shownAnchor.name, get(attested, 'name')],
        ['description', shownAnchor.description, get(attested, 'description')],
    ] as const)
        for (const [language, text] of Object.entries(shown))
            if (!isObject(proven) || get(proven, language) !== text)
                warnings.push(
                    `the trust anchor shows the ${kind} '${text}' (${language}), not the one of the network in the proof`,
                );

    const resultStation: VerifiedChargingStation = {
        roamingNetwork: {
            id: asText(attested['@id']),
            name: firstText(get(attested, 'name')),
            description: firstText(get(attested, 'description')),
        },
        operator,
        chargingPool: pool,
        chargingStation: station,
        evses,
        tariffs,
        operatorSigningKeys: POIPublicKey.parseAll(
            get(operator, 'signingKeys'),
            `signing keys of the charging station operator '${asText(operator['@id'])}'`,
        ),
        manufacturer,
        energyMeters,
        energyMeterModels,
        certificates,
        transparencySoftware: transparencySoftwareOf(attested, station, energyMeters, certificates, warnings),
        attested,
        commitId: parsed.commitId,
        revision: parsed.revision,
        eTag: verified.eTag,
        attestedBy: verified.attestedBy,
        verification: {
            at: anchor instanceof TrustContext ? anchor.evaluatedAt : timeOf(options.at),
            validUntil: verified.validUntil,
        },
        warnings,
    };

    STATION_BASIS.set(resultStation, anchor);

    return { station: resultStation, verified };
}

/** The current price of an entity, by a verified price statement. */
export interface VerifiedPrice {
    readonly statement: PriceStatement;
    /** The digest of the statement, which a checkpoint names and its proof proves (12.3). */
    readonly digest: string;
}

/**
 * Verifies price statements (12.4) against what a verified proof of a charging station gives: each one of its pool, the
 * station or one of its EVSEs, signed by a signing key of the operator that may sign `priceStatements` and was valid when
 * it signed, naming only charging tariffs of that entity, the statements of one entity a chain. Returns the statement of
 * each entity valid at `at`, now by default, where there is one, and its key valid then as well: a statement is valid
 * no longer than its key, whatever its `signedAt` says (12.1). Between supplied observations of the same entity
 * the sequence may advance by at most 1,000,000 (12.2). A lone observation has no known predecessor to compare.
 */
export function verifyPriceStatements(
    station: VerifiedChargingStation,
    statements: JSONValue,
    options: { at?: number | Date | string } = {},
): Map<string, VerifiedPrice> {
    return verifyPriceHistory(station, statements, options).current;
}

/** Include the checked predecessors for cross-source comparisons, after all checks have succeeded. */
export function verifyPriceHistory(
    station: VerifiedChargingStation,
    statements: JSONValue,
    options: { at?: number | Date | string },
): {
    current: Map<string, VerifiedPrice>;
    chains: Map<string, PriceStatement[]>;
} {
    const list = isArray(statements)
        ? statements
        : isObject(statements) && isArray(get(statements, 'priceStatements'))
          ? (get(statements, 'priceStatements') as JSONValue[])
          : undefined;

    if (list === undefined) throw new POIError('Price statements are an array, or {"priceStatements": [ … ]}!');

    const time = timeOf(options.at);
    const operatorId = asText(station.operator['@id']);
    currentBudget()?.ensure('maxPriceStatements', list.length);
    // By the chains of their price statements: an entity in any spelling (12.1).
    const entities = new Map(
        [
            { type: 'ChargingPool', id: asText(station.chargingPool['@id']), tariffs: undefined },
            { type: 'ChargingStation', id: asText(station.chargingStation['@id']), tariffs: undefined },
            ...station.evses.map(evse => ({
                type: 'EVSE',
                id: asText(evse['@id']),
                tariffs: new Set((station.tariffs.get(asText(evse['@id'])) ?? []).map(tariff => asText(tariff['@id']))),
            })),
        ].map((entity): [string, { type: string; id: string; tariffs: Set<string> | undefined }] => [
            priceStatementChainOf(entity.type, entity.id),
            entity,
        ]),
    );

    const byEntity = new Map<string, PriceStatement[]>();
    const seen = new Map<string, Set<string>>();
    const signedWith = new Map<string, POIPublicKey>();

    for (const item of list) {
        const statement = PriceStatement.parse(item);
        const key = `${statement.entityType}:${statement.entityId}`;
        const entity = entities.get(statement.chain);

        if (entity === undefined)
            throw new POIError(
                `The price statement of the ${statement.entityType} '${statement.entityId}' is none of the station, its pool or its EVSEs!`,
            );

        // One spelling per entity, the roaming network's: another one would be a chain of its own to everybody comparing texts.
        if (entity.id !== statement.entityId)
            throw new POIError(
                `The price statement names the ${statement.entityType} '${entity.id}' as '${statement.entityId}': it has to name it as the roaming network does!`,
            );

        const digest = statement.digestHex();
        signedWith.set(digest, statement.verify(station.roamingNetwork.id, operatorId, station.operatorSigningKeys));

        // The prices of an EVSE apply to the charging tariffs the proof gives, those of the EVSE (12.4).
        if (entity.tariffs !== undefined)
            for (const price of statement.prices)
                if (!entity.tariffs.has(asText(price['chargingTariffId'])))
                    throw new POIError(
                        `The price statement of the EVSE '${statement.entityId}' names the charging tariff '${asText(price['chargingTariffId'])}', which is not one of its own!`,
                    );

        // A statement given again, also as its ECDSA twin, is that statement, not a second one of its sequence.
        const digests = seen.get(key) ?? new Set<string>();
        if (digests.has(digest)) continue;
        digests.add(digest);
        seen.set(key, digests);
        const chain = byEntity.get(key) ?? [];
        chain.push(statement);
        byEntity.set(key, chain);
    }

    const current = new Map<string, VerifiedPrice>();

    for (const [key, chain] of byEntity) {
        chain.sort((left, right) => left.sequence - right.sequence);

        if (new Set(chain.map(statement => statement.sequence)).size !== chain.length)
            throw new POIError(`Two price statements of one sequence of '${chain[0]?.chain ?? key}': a split view!`);

        // Compare supplied observations only. Missing intermediate statements do not prove continuity.
        chain.forEach((statement, index) => {
            const before = chain[index - 1];
            if (before === undefined) return;
            const advance = statement.sequence - before.sequence;
            if (advance > MAX_STATEMENT_SEQUENCE_GAP)
                throw new POIError(
                    `The price statement ${statement.sequence} of the ${statement.entityType} '${statement.entityId}' lies more than ${MAX_STATEMENT_SEQUENCE_GAP} beyond the one before, ${before.sequence}!`,
                );
            if (advance === 1) verifyPriceStatementChain([before, statement]);
        });

        // The latest statement valid now: a later one replaces it from its validFrom on. Valid no longer than its key.
        const valid = [...chain].reverse().find(statement => statement.validFrom <= time);

        if (valid?.isValidAt(time) === true && signedWith.get(valid.digestHex())?.isValidAt(time) === true)
            current.set(key, { statement: valid, digest: valid.digestHex() });
    }

    return { current, chains: byEntity };
}

/** The verified operational status (and optional reservation) of an entity at an evaluation instant (12.6, 14.11). */
export interface VerifiedStatus {
    readonly statement: StatusStatement;
    /** The digest of the statement, which a checkpoint names and its proof proves (12.6). */
    readonly digest: string;
}

/**
 * Verifies operational status statements (12.6, 14.11) against a verified proof of a charging station: each one of its
 * pool, the station or one of its EVSEs in exact spelling, signed by a signing key of the operator that may sign
 * `statusStatements` and was valid when it signed, forming a contiguous `follows` chain with non-decreasing `validFrom`
 * per entity, between supplied observations advancing by at most 1,000,000 (12.6). Returns the active statement of each entity at `options.at` (`station.verification.at` by default).
 */
export function verifyStatusStatements(
    station: VerifiedChargingStation,
    statements: JSONValue | readonly StatusStatement[],
    options: { at?: number | Date | string } = {},
): Map<string, VerifiedStatus> {
    let items: readonly (JSONValue | StatusStatement)[] | undefined;

    if (Array.isArray(statements)) items = statements;
    else if (isObject(statements as JSONValue) && isArray(get(statements as JSONObject, 'statusStatements')))
        items = get(statements as JSONObject, 'statusStatements') as JSONValue[];

    if (items === undefined) throw new POIError('Status statements are an array, or {"statusStatements": [ … ]}!');

    const time = options.at !== undefined ? timeOf(options.at) : station.verification.at;
    const operatorId = asText(station.operator['@id']);
    const entities = new Map(
        [
            { type: 'ChargingPool', id: asText(station.chargingPool['@id']) },
            { type: 'ChargingStation', id: asText(station.chargingStation['@id']) },
            ...station.evses.map(evse => ({ type: 'EVSE', id: asText(evse['@id']) })),
        ].map((entity): [string, { type: string; id: string }] => [statusStatementChainOf(entity.type, entity.id), entity]),
    );

    const byEntity = new Map<string, StatusStatement[]>();
    const signedWith = new Map<string, POIPublicKey>();

    for (const item of items) {
        const statement = item instanceof StatusStatement ? item : StatusStatement.parse(item);
        const key = `${statement.entityType}:${statement.entityId}`;
        const entity = entities.get(statement.chain);

        if (entity === undefined)
            throw new POIError(
                `The status statement of the ${statement.entityType} '${statement.entityId}' is none of the station, its pool or its EVSEs!`,
            );

        if (entity.id !== statement.entityId)
            throw new POIError(
                `The status statement names the ${statement.entityType} '${entity.id}' as '${statement.entityId}': it has to name it as the roaming network does!`,
            );

        signedWith.set(
            statement.digestHex(),
            statement.verify(station.roamingNetwork.id, operatorId, station.operatorSigningKeys),
        );

        const known = byEntity.get(key) ?? [];
        if (!known.some(other => other.digestHex() === statement.digestHex())) byEntity.set(key, [...known, statement]);
    }

    const current = new Map<string, VerifiedStatus>();

    for (const [key, chain] of byEntity) {
        chain.sort((left, right) => left.sequence - right.sequence);

        if (new Set(chain.map(statement => statement.sequence)).size !== chain.length)
            throw new POIError(`Two status statements of one sequence of '${chain[0]?.chain ?? key}': a split view!`);

        // No gap a server would not have taken (12.6), before the chain is followed, pair by pair as WWCP_POI3 checks it (P7).
        chain.forEach((statement, index) => {
            const before = chain[index - 1];
            if (before === undefined) return;
            if (statement.sequence - before.sequence > MAX_STATEMENT_SEQUENCE_GAP)
                throw new POIError(
                    `The status statement ${statement.sequence} of the ${statement.entityType} '${statement.entityId}' lies more than ${MAX_STATEMENT_SEQUENCE_GAP} beyond the one before, ${before.sequence}!`,
                );
            verifyStatusStatementChain([before, statement]);
        });

        const valid = [...chain].reverse().find(statement => statement.validFrom <= time);

        if (valid?.isValidAt(time) === true && signedWith.get(valid.digestHex())?.isValidAt(time) === true)
            current.set(key, { statement: valid, digest: valid.digestHex() });
    }

    return current;
}
