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

import { isLowerHex } from '../encoding/text.ts';
import { parseTimestamp, toTimestamp } from '../common.ts';
import { ordinal, prettyJSON } from '../json/canonical.ts';
import { parseJSON } from '../json/parse.ts';
import { asText, get, isArray, isObject, type JSONValue } from '../json/value.ts';
import { ignoringCase } from '../network/identifications.ts';
import { trimmed } from '../network/versionTexts.ts';
import type { Attestation } from '../proofs/attestation.ts';
import { PriceStatement, priceStatementChainOf } from '../proofs/priceStatement.ts';
import { MAX_STATEMENT_SEQUENCE_GAP, type VerifiedChargingStation } from './chargingStation.ts';
import { POIError } from '../errors.ts';

/** The version of a roaming network seen last. */
interface SeenVersion {
    readonly commitId: string;
    readonly revision: number;
    /**
     * When the last of the keys that attested it did so again: the earliest of their latest attestations, so that one key
     * alone does not renew an old version of a quorum.
     */
    readonly attestedAt: number;
}

/** What was seen last of a roaming network: its version, and the price statement of each entity by its chain. */
interface SeenNetwork {
    readonly id: string;
    readonly version: SeenVersion;
    readonly priceStatements: ReadonlyMap<string, PriceStatement>;
}

/** What was seen last of all roaming networks at some time, by their identifications without case; never changed. */
export type Seen = ReadonlyMap<string, SeenNetwork>;

const SEEN = new WeakMap<LastSeenVersions, Seen>();

/**
 * The latest versions a client saw of roaming networks and of the price statements of their charging pools, charging
 * stations and EVSEs (`LastSeenVersions` of WWCP_POI3): with them, a server giving an older one is found out, although all
 * it gives is validly signed - a price statement without `validUntil` is valid until the next one (SPECIFICATION.md 12.1),
 * so nothing it gives tells that there is a next one. Kept by the caller of `POIClient.chargingStation` and given with
 * every call: one for all charging stations and roaming networks, also of calls at the same time. `toText()` and `parse`
 * keep it across a restart. It is local state of the client (13.5) and proves nothing: what no server ever gave here is not
 * missed.
 */
export class LastSeenVersions {
    constructor() {
        SEEN.set(this, new Map());
    }

    /**
     * Forgets what was seen of the given roaming network, e.g. when its operator says that what its servers give now is right
     * although it contradicts what was seen: the next answer is taken as the first one. Whether anything was seen of it.
     */
    public forget(roamingNetworkId: string): boolean {
        const networks = new Map(seenBy(this));
        const forgotten = networks.delete(networkKeyOf(roamingNetworkId));
        SEEN.set(this, networks);
        return forgotten;
    }

    /** What is seen last by now as JSON text, to be kept across a restart, as WWCP_POI3 writes it. */
    public toText(): string {
        return prettyJSON({
            roamingNetworks: [...seenBy(this).values()]
                .sort((left, right) => ordinal(left.id, right.id))
                .map(({ id, version, priceStatements }) => ({
                    roamingNetworkId: id,
                    commitId: version.commitId,
                    revision: version.revision,
                    attestedAt: toTimestamp(version.attestedAt),
                    priceStatements: [...priceStatements]
                        .sort(([left], [right]) => ordinal(left, right))
                        .map(([, statement]) => statement.json),
                })),
        });
    }

    /**
     * Reads what `toText()` gave. It is taken as it was seen, its signatures not verified again: keep it where only the
     * client writes.
     */
    public static parse(text: string): LastSeenVersions {
        let json: JSONValue;

        try {
            json = parseJSON(text);
        } catch (e) {
            throw new POIError(`The latest versions seen are no JSON: ${e instanceof Error ? e.message : String(e)}`, {
                cause: e,
            });
        }

        const given = isObject(json) ? get(json, 'roamingNetworks') : undefined;

        if (!isArray(given)) throw new POIError("The latest versions seen are a JSON object with an array 'roamingNetworks'!");

        const networks = new Map<string, SeenNetwork>();

        for (const item of given) {
            const network = seenNetwork(item);
            const key = networkKeyOf(network.id);

            if (networks.has(key)) throw new POIError(`The latest versions seen name the roaming network '${network.id}' twice!`);

            networks.set(key, network);
        }

        const lastSeen = new LastSeenVersions();
        SEEN.set(lastSeen, networks);
        return lastSeen;
    }
}

const networkKeyOf = (id: string): string => ignoringCase(trimmed(id));

function seenNetwork(json: JSONValue): SeenNetwork {
    const invalid = (): POIError => new POIError('The latest versions seen name an invalid roaming network!');

    if (!isObject(json)) throw invalid();

    const id = get(json, 'roamingNetworkId');
    const commitId = get(json, 'commitId');
    const revision = get(json, 'revision');
    const written = get(json, 'attestedAt');
    const statements = get(json, 'priceStatements');

    if (
        typeof id !== 'string' ||
        trimmed(id).length === 0 ||
        !isLowerHex(commitId) ||
        ![64, 96, 128].includes(commitId.length) ||
        typeof revision !== 'number' ||
        !Number.isSafeInteger(revision) ||
        revision < 0 ||
        typeof written !== 'string' ||
        !isArray(statements)
    )
        throw invalid();

    let attestedAt: number;

    try {
        attestedAt = parseTimestamp(written);
    } catch {
        throw invalid();
    }

    const priceStatements = new Map<string, PriceStatement>();

    for (const item of statements) {
        const statement = seenStatement(id, item);

        if (networkKeyOf(statement.roamingNetworkId) !== networkKeyOf(id) || priceStatements.has(statement.chain))
            throw new POIError(
                `The price statement ${statement.sequence} of the ${statement.entityType} '${statement.entityId}' is of another roaming network than '${id}', or a second one of its entity!`,
            );

        priceStatements.set(statement.chain, statement);
    }

    return { id, version: { commitId, revision, attestedAt }, priceStatements };
}

function seenStatement(networkId: string, json: JSONValue): PriceStatement {
    const invalid = (reason: string, cause?: unknown): POIError =>
        new POIError(
            `The latest versions seen of the roaming network '${networkId}' have an invalid price statement: ${reason}`,
            {
                cause,
            },
        );

    if (!isObject(json)) throw invalid('no JSON object');

    try {
        return PriceStatement.parse(json);
    } catch (e) {
        throw invalid(e instanceof Error ? e.message : String(e), e);
    }
}

/** Internal. What is seen last by now, as it stays when more is seen: what an answer is compared with that is asked for now. */
export function seenBy(lastSeen: LastSeenVersions): Seen {
    const seen = SEEN.get(lastSeen);
    if (seen === undefined) throw new POIError('The latest versions seen are none!', { code: 'INVALID_POLICY' });
    return seen;
}

/**
 * Whether it is an older version than the given one: another one, attested no later and of no higher revision. One attested
 * later is none, also with a lower revision: it is what the operator says to be its version now, and the revisions of the
 * next epoch begin at 0 again.
 */
const isOlder = (version: SeenVersion, than: SeenVersion): boolean =>
    version.commitId !== than.commitId && version.attestedAt <= than.attestedAt && version.revision <= than.revision;

/** What a server gave of a charging station, verified. */
interface GivenVersions {
    readonly station: VerifiedChargingStation;
    /** The attestations of its version that count. */
    readonly attestations: readonly Attestation[];
    /** The verified price statements of each entity, in the order of their sequences. */
    readonly chains: Iterable<readonly PriceStatement[]>;
    /** The EVSE asked for; all of the station where the station was asked for. */
    readonly evseId?: string | undefined;
}

/**
 * Internal. Takes the versions given as the latest ones seen; or tells why not, and takes nothing of them, where they are
 * older than what had been seen when they were asked for, or something else in the place of anything seen. Refused is:
 *
 * - an older version of the roaming network than the one seen last (`isOlder`);
 * - an earlier price statement than the one seen last of the same entity, once that one is in force;
 * - another price statement of the sequence of the one seen last, or a next one not naming its digest;
 * - no price statement of the pool, the station or an EVSE asked for, where the one seen last is still valid: the prices of
 *   the charging tariff itself, or of the station or the pool, would be taken for the current ones.
 *
 * Its price statements must be verified: a server could else have every later one refused with a high sequence. `before` is
 * what had been seen when they were asked for: a server is not behind that answered while another one gave something new.
 */
export function takeVersions(lastSeen: LastSeenVersions, given: GivenVersions, before: Seen): string | undefined {
    const { station, attestations } = given;
    const { at } = station.verification;
    const id = station.roamingNetwork.id;
    const key = networkKeyOf(id);
    const latestByKey = new Map<string, number>();

    for (const { keyId, signedAt } of attestations)
        latestByKey.set(keyId, Math.max(signedAt, latestByKey.get(keyId) ?? signedAt));

    const version: SeenVersion = {
        commitId: station.commitId,
        revision: station.revision,
        attestedAt: Math.min(...latestByKey.values()),
    };
    const chains = new Map<string, { readonly statements: readonly PriceStatement[]; readonly last: PriceStatement }>();

    for (const statements of given.chains) {
        const last = statements.at(-1);
        if (last !== undefined) chains.set(last.chain, { statements, last });
    }

    const seen = seenBy(lastSeen);
    const then = before.get(key);
    const now = seen.get(key);

    if (then !== undefined && isOlder(version, then.version))
        return `The version of the roaming network '${id}' is an older one: revision ${version.revision}, attested at ${toTimestamp(version.attestedAt)}, after revision ${then.version.revision}, attested at ${toTimestamp(then.version.attestedAt)}, was seen!`;

    for (const [chain, { statements, last }] of chains) {
        const seenThen = then?.priceStatements.get(chain);

        if (seenThen !== undefined) {
            const contradiction = contradictionOf(seenThen, statements);
            if (contradiction !== undefined) return contradiction;

            // One seen that is not in force yet replaces nothing yet.
            if (last.sequence < seenThen.sequence && seenThen.validFrom <= at)
                return `The price statement ${last.sequence} of the ${seenThen.entityType} '${seenThen.entityId}' is an older one: its price statement ${seenThen.sequence} was seen!`;
        }

        const seenNow = now?.priceStatements.get(chain);
        const contradiction = seenNow === undefined ? undefined : contradictionOf(seenNow, statements);
        if (contradiction !== undefined) return contradiction;
    }

    if (then !== undefined)
        for (const chain of [
            priceStatementChainOf('ChargingPool', asText(station.chargingPool['@id'])),
            priceStatementChainOf('ChargingStation', asText(station.chargingStation['@id'])),
            ...(given.evseId === undefined ? station.evses.map(evse => asText(evse['@id'])) : [given.evseId]).map(evseId =>
                priceStatementChainOf('EVSE', evseId),
            ),
        ]) {
            const missing = then.priceStatements.get(chain);

            if (
                missing?.isValidAt(at) === true &&
                !chains.has(chain) &&
                station.operatorSigningKeys.some(signingKey => signingKey.id === missing.keyId && signingKey.isValidAt(at))
            )
                return `The price statement of the ${missing.entityType} '${missing.entityId}' is missing, although its price statement ${missing.sequence} was seen and is still valid!`;
        }

    const priceStatements = new Map(now?.priceStatements);

    for (const [chain, { last }] of chains)
        if (last.sequence > (priceStatements.get(chain)?.sequence ?? -1)) priceStatements.set(chain, last);

    SEEN.set(lastSeen, new Map(seen).set(key, { id: now?.id ?? id, version: latestOf(version, now?.version), priceStatements }));

    return undefined;
}

/** Never back in time: a version of a higher revision may have been attested earlier, by another server. */
function latestOf(version: SeenVersion, now: SeenVersion | undefined): SeenVersion {
    if (now === undefined) return version;
    if (isOlder(version, now)) return now;
    return { ...version, attestedAt: Math.max(version.attestedAt, now.attestedAt) };
}

/**
 * Why the given price statements of an entity, in the order of their sequences, are not of one chain with the one seen of
 * it, if they are not.
 */
function contradictionOf(seen: PriceStatement, statements: readonly PriceStatement[]): string | undefined {
    const entity = `the ${seen.entityType} '${seen.entityId}'`;
    const digest = seen.digestHex();

    if (statements.some(statement => statement.sequence === seen.sequence && statement.digestHex() !== digest))
        return `The price statement ${seen.sequence} of ${entity} is another one than the one seen: a split view!`;

    const next = statements.find(statement => statement.sequence > seen.sequence);

    if (next === undefined) return undefined;

    if (next.sequence === seen.sequence + 1 && next.previous !== digest)
        return `The price statement ${next.sequence} of ${entity} does not follow the one seen before!`;

    if (next.sequence - seen.sequence > MAX_STATEMENT_SEQUENCE_GAP)
        return `The price statement ${next.sequence} of ${entity} lies more than ${MAX_STATEMENT_SEQUENCE_GAP} beyond the one seen before, ${seen.sequence}!`;

    return undefined;
}
