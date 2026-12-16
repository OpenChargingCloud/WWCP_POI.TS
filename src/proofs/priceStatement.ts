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

import { checkContext, onlyProperties, parseTimestamp, requireArray, requireInteger, requireObject, requireString, toTimestamp, CONTEXT_PREFIX } from '../common.ts';
import { canonicalJSONBytes, ordinal } from '../json/canonical.ts';
import { get, isArray, isObject, without, type JSONObject, type JSONValue } from '../json/value.ts';
import { bytesEqual, fromHex, isLowerHex, toHex } from '../encoding/text.ts';
import { hash, hashAlgorithmOfIdentification, type HashAlgorithm } from '../crypto/hash.ts';
import { verifySignature }           from '../crypto/signature.ts';
import { leafHash, merkleRootOfLeafHashes, parseAuditPath, rootFromAuditPath } from '../merkle.ts';
import { KeyUsages, type POIPublicKey } from '../keys.ts';
import type { Checkpoint }           from '../history/checkpoint.ts';
import { EpochProfiles }             from '../history/epoch.ts';
import { ignoringCase }              from '../network/identifications.ts';
import { context, evseId, operatorOf, poolId, stationId, tariffId, Thrown, type Id } from '../network/poiJSON.ts';
import { tariffElement }             from '../network/reading.ts';
import { trimmed }                   from '../network/versionTexts.ts';
import { notWritten }                from '../network/writtenForm.ts';
import { POIError }                  from '../errors.ts';


export const PRICE_STATEMENT_CONTEXT        = CONTEXT_PREFIX + 'roamingNetwork/priceStatement/v1';
export const PRICE_STATEMENT_PROOF_CONTEXT  = CONTEXT_PREFIX + 'roamingNetwork/priceStatementProof/v1';

/** The entities a price statement is of (12.1). */
export const PRICE_STATEMENT_ENTITY_TYPES = [ 'ChargingPool', 'ChargingStation', 'EVSE' ] as const;

/** The highest sequence of a price statement (12.1): 2^53 − 1, the highest integer every JSON reader holds exactly; a chain there ends. */
export const MAX_PRICE_STATEMENT_SEQUENCE = Number.MAX_SAFE_INTEGER;

const PRICE_STATEMENT_PROPERTIES: readonly string[] = [ '@context', 'roamingNetworkId', 'entityType', 'entityId', 'priceStatus', 'validFrom', 'validUntil',
                                                        'sequence', 'previous', 'after', 'role', 'signer', 'signedAt', 'algorithm', 'keyId', 'value' ];

/**
 * A timestamp of a price statement as `TryParseTimestamp` of WWCP_POI3 reads it: undefined where it is not given, null
 * where it is not written exactly as yyyy-MM-ddTHH:mm:ss.fffZ.
 */
function writtenTimestamp(json: JSONObject, property: string): number | undefined | null {
    const text = get(json, property);
    if (text === undefined)
        return undefined;
    if (typeof text !== 'string')
        return null;
    try {
        return parseTimestamp(text);
    }
    catch {
        return null;
    }
}

/**
 * The key of the chain of price statements of an entity (12.1, `RoamingNetworkHistory.ChainOf`): its type and its
 * identification as identifications compare, without `*`, whitespace around it, or case, so that two spellings of one
 * EVSE, `DE*GEF*E1*1` and `DE*GEF*E11`, are one chain, and a split view between them is seen.
 */
export const priceStatementChainOf = (entityType: string, entityId: string): string =>
    `${entityType}:${ignoringCase(trimmed(entityId).replaceAll('*', ''))}`;

const PRICE_STATUS_CONTEXT   = CONTEXT_PREFIX + 'roamingNetwork/chargingPrices/v1';
const TARIFF_PRICES_CONTEXT  = CONTEXT_PREFIX + 'roamingNetwork/chargingTariffPrices/v1';

/**
 * The prices of a charging tariff in a price status as WWCP_POI3 reads them (`ChargingTariffPrices.TryParse`): the
 * tariff by its identification, `{operatorId}*T{suffix}` (SPECIFICATION.md 2, 12.1), and its elements, at least one, as
 * a tariff has them, written as a charging tariff holds them; the identification of the tariff, or the error.
 */
function tariffPrices(value: JSONValue): Id | string {

    if (!isObject(value))
        return 'The prices of a charging tariff must be a JSON object { chargingTariffId, elements }!';

    const unknown = Object.keys(value).find(key => ![ '@context', 'chargingTariffId', 'elements' ].includes(key));

    if (unknown !== undefined)
        return `Unknown property '${unknown}' of the prices of a charging tariff!`;

    const contextError = context(value, TARIFF_PRICES_CONTEXT, `The JSON-LD context of the prices of a charging tariff must be '${TARIFF_PRICES_CONTEXT}'!`);

    if (contextError !== undefined)
        return contextError;

    const given = get(value, 'chargingTariffId');
    const id    = typeof given === 'string' ? tariffId(given) : undefined;

    if (id === undefined)
        return "The prices of a charging tariff need a valid 'chargingTariffId'!";

    const elements = get(value, 'elements');

    if (!isArray(elements) || elements.length === 0)
        return `The prices of the charging tariff '${id.text}' need their elements as a JSON array, at least one!`;

    for (const element of elements) {
        const error = isObject(element) ? tariffElement(element) : 'A charging tariff element must be a JSON object!';
        if (error !== undefined)
            return error;
    }

    // Written as a charging tariff holds them, as a version holds the elements of a tariff (12.1): an element naming a
    // restriction this reader does not know, e.g., would else be priced by it where its signer did not price it.
    const found = notWritten(elements, 'elements', 'elements', 'version');

    if (found !== undefined)
        return `'${found.path}' of the prices of the charging tariff '${id.text}' is not written as a charging tariff holds it: ${found.reason}!`;

    return id;

}

/**
 * The error of a price status as WWCP_POI3 reads it (`ChargingPrices.TryParse`): its prices, of each charging tariff
 * once; undefined where it reads it.
 */
function priceStatusError(json: JSONObject): string | undefined {

    const prices = get(json, 'prices');

    if (!isArray(prices))
        return 'A price status must be a JSON object { prices: [ { chargingTariffId, elements }, … ] }!';

    const unknown = Object.keys(json).find(key => key !== '@context' && key !== 'prices');

    if (unknown !== undefined)
        return `Unknown property '${unknown}' of a price status!`;

    const contextError = context(json, PRICE_STATUS_CONTEXT, `The JSON-LD context of a price status must be '${PRICE_STATUS_CONTEXT}'!`);

    if (contextError !== undefined)
        return contextError;

    const named = new Set<string>();

    for (const price of prices) {

        const id = tariffPrices(price);

        if (typeof id === 'string')
            return id;

        if (named.has(id.key))
            return `A price status must name the charging tariff '${id.text}' only once!`;

        named.add(id.key);

    }

    return undefined;

}


/**
 * A price statement (SPECIFICATION.md section 12): the price status of a charging pool, station or EVSE, ad hoc prices
 * replacing the elements of charging tariffs of its operator, signed by the operator when it sets the price, chained per
 * entity by `sequence` and `previous`.
 */
export class PriceStatement {

    private constructor(
        public readonly roamingNetworkId:  string,
        public readonly entityType:        string,
        public readonly entityId:          string,
        public readonly priceStatus:       JSONObject,
        public readonly validFrom:         number,
        public readonly validUntil:        number | undefined,
        public readonly sequence:          number,
        public readonly previous:          string | undefined,
        public readonly after:             string | undefined,
        public readonly role:              string,
        public readonly signer:            string,
        public readonly signedAt:          number,
        public readonly algorithm:         string,
        public readonly keyId:             string,
        public readonly value:             string,
        /** The statement as signed and hashed: with its `@context`, as it was given. */
        public readonly json:              JSONObject
    ) {}


    /**
     * Reads a price statement as `RoamingNetworkPriceStatement.TryParse` of WWCP_POI3 does (12.1), in its order and words:
     * unknown properties, `@context`, the roaming network, the entity type and identification, the price status, the
     * validity, `sequence` and `previous`, `after`, role and signer, `signedAt`, the signature, and the validity again.
     */
    public static parse(value: JSONValue | undefined): PriceStatement {

        const given = requireObject(value, 'A price statement');

        for (const property of Object.keys(given))
            if (!PRICE_STATEMENT_PROPERTIES.includes(property))
                throw new POIError(`Unknown property '${property}' of a price statement!`);

        if (get(given, '@context') !== undefined && get(given, '@context') !== PRICE_STATEMENT_CONTEXT)
            throw new POIError(`The JSON-LD context of the price statement must be '${PRICE_STATEMENT_CONTEXT}'!`);

        const json             = { ...given, '@context': PRICE_STATEMENT_CONTEXT };
        const roamingNetworkId = requireString(json, 'roamingNetworkId', 'The roaming network of a price statement');
        const entityType       = get(json, 'entityType');

        if (typeof entityType !== 'string' || !(PRICE_STATEMENT_ENTITY_TYPES as readonly string[]).includes(entityType))
            throw new POIError('The entity type of a price statement must be ChargingPool, ChargingStation or EVSE!');

        const entityId = get(json, 'entityId');
        const member   = typeof entityId !== 'string'
                             ? undefined
                             : entityType === 'ChargingPool'
                                   ? poolId(entityId)
                                   : entityType === 'ChargingStation'
                                         ? stationId(entityId)
                                         : evseId(entityId);

        if (typeof entityId !== 'string' || member === undefined)
            throw new POIError(`Missing or invalid identification of the ${entityType} of the price statement!`);

        // The price status as WWCP_POI3 reads it, in its words; what it throws reading it, bare, as its TryParse gives it.
        const priceStatus = get(json, 'priceStatus');

        if (!isObject(priceStatus))
            throw new POIError('A price statement needs its price status!');

        let priceStatusInvalid: string | undefined;

        try {
            priceStatusInvalid = priceStatusError(priceStatus);
        }
        catch (e) {
            if (e instanceof Thrown)
                throw new POIError(e.message);
            throw e;
        }

        if (priceStatusInvalid !== undefined)
            throw new POIError(`Invalid price status of the price statement: ${priceStatusInvalid}`);

        const validFrom = writtenTimestamp(json, 'validFrom');

        if (validFrom === undefined || validFrom === null)
            throw new POIError('The beginning of the validity must be written as yyyy-MM-ddTHH:mm:ss.fffZ!');

        const validUntil = writtenTimestamp(json, 'validUntil');

        if (validUntil === null)
            throw new POIError('The end of the validity must be written as yyyy-MM-ddTHH:mm:ss.fffZ!');

        // A whole number from 0 to 2^53 - 1 (12.1), as JSON writes it.
        const sequence = get(json, 'sequence');

        if (typeof sequence !== 'number' || !Number.isSafeInteger(sequence) || sequence < 0 || sequence > MAX_PRICE_STATEMENT_SEQUENCE)
            throw new POIError('Missing or invalid sequence!');

        const previous = get(json, 'previous');

        if (previous !== undefined && !isLowerHex(previous, 32))
            throw new POIError('The digest of the statement before must be 64 lowercase hexadecimal digits!');

        if ((sequence === 0) !== (previous === undefined))
            throw new POIError('A price statement names the digest of the one before it, unless it is the first one of its entity!');

        const after = get(json, 'after');

        if (after !== undefined && !isLowerHex(after, 32) && !isLowerHex(after, 48) && !isLowerHex(after, 64))
            throw new POIError('The checkpoint a price statement was made after must be a checkpoint identification!');

        // A missing role and any other one are refused in one sentence, as WWCP_POI3 does.
        if (get(json, 'role') !== 'chargingStationOperator')
            throw new POIError("A price statement is signed in the role 'chargingStationOperator'!");

        const signer   = get(json, 'signer');
        const operator = operatorOf(member);

        if (signer !== operator)
            throw new POIError(`A price statement of the ${entityType} '${entityId}' is signed by its operator '${operator}'!`);

        const signedAt = writtenTimestamp(json, 'signedAt');

        if (signedAt === undefined || signedAt === null)
            throw new POIError('The signing timestamp must be written as yyyy-MM-ddTHH:mm:ss.fffZ!');

        const algorithm = get(json, 'algorithm');
        const keyId     = get(json, 'keyId');
        const sigValue  = get(json, 'value');

        if (typeof algorithm !== 'string' || algorithm.length === 0 ||
            typeof keyId     !== 'string' || keyId.    length === 0 ||
            typeof sigValue  !== 'string' || sigValue. length === 0)
            throw new POIError('A price statement requires an algorithm, a key identification and a value!');

        if (validFrom < signedAt)
            throw new POIError('A price statement is not valid before it was signed!');

        if (validUntil !== undefined && validUntil <= validFrom)
            throw new POIError('A price statement must be valid until after it is valid from!');

        return new PriceStatement(
                   roamingNetworkId,
                   entityType,
                   entityId,
                   priceStatus,
                   validFrom,
                   validUntil,
                   sequence,
                   previous,
                   after,
                   'chargingStationOperator',
                   operator,
                   signedAt,
                   algorithm,
                   keyId,
                   sigValue,
                   json
               );

    }


    /** The signature input (12.1): the statement without `value`, with its `@context`. */
    public signingBytes(): Uint8Array {
        return canonicalJSONBytes(without(this.json, 'value'));
    }

    /**
     * The digest (12.1): the SHA-256 of its signature input, its signature value left out. Another valid signature of the
     * same statement, as the ECDSA twin `(r, n − s)` anybody can make of one, is the same statement, of the same digest.
     */
    public digest(): Uint8Array {
        return hash('sha256', this.signingBytes());
    }

    public digestHex(): string {
        return toHex(this.digest());
    }

    /** The charging tariffs it names, with their elements. */
    public get prices(): JSONObject[] {
        return (this.priceStatus['prices'] as JSONObject[]);
    }

    /** The key of the chain it is of: its entity, in any spelling (`priceStatementChainOf`). */
    public get chain(): string {
        return priceStatementChainOf(this.entityType, this.entityId);
    }


    /**
     * Verifies the statement against the signing keys of the operator of its entity (12.1, 12.4): of this roaming network,
     * signed in its role by the operator its identification names, with one of its signing keys valid at `signedAt` that
     * may sign `priceStatements`, the signature valid.
     */
    public verify(roamingNetworkId: string, operatorId: string, signingKeys: readonly POIPublicKey[]): POIPublicKey {

        if (this.roamingNetworkId !== roamingNetworkId)
            throw new POIError(`The price statement is one of the roaming network '${this.roamingNetworkId}', not of '${roamingNetworkId}'!`);

        if (this.signer !== operatorId || !this.entityId.startsWith(operatorId + '*'))
            throw new POIError(`The price statement of the ${this.entityType} '${this.entityId}' is not signed by its operator '${operatorId}'!`);

        const key = signingKeys.find(signingKey => signingKey.id === this.keyId);

        if (key === undefined)
            throw new POIError(`The key '${this.keyId}' is no signing key of the charging station operator '${operatorId}'!`);

        if (!key.isValidAt(this.signedAt))
            throw new POIError(`The signing key '${key.id}' of the charging station operator '${operatorId}' was not valid when the price statement was signed!`);

        if (!key.maySign(KeyUsages.PriceStatements))
            throw new POIError(`The signing key '${key.id}' of the charging station operator '${operatorId}' may not sign 'priceStatements', only '${key.usages.join(', ')}'!`);

        try {
            verifySignature(this.algorithm, key.key, this.signingBytes(), this.value);
        }
        catch (e) {
            throw new POIError(`The signature of the price statement is invalid: ${e instanceof Error ? e.message : String(e)}`);
        }

        return key;

    }

    /** Whether it is valid at the given point in time: from `validFrom`, until `validUntil` where it names one. */
    public isValidAt(time: number): boolean {
        return this.validFrom <= time && (this.validUntil === undefined || time <= this.validUntil);
    }

    /** Whether it is the next statement of the given one: of the same entity, in any spelling, one sequence more, naming its digest. */
    public follows(previous: PriceStatement): boolean {
        return this.chain    === previous.chain        &&
               this.sequence === previous.sequence + 1 &&
               this.previous === previous.digestHex();
    }

}


/** Checks a chain of statements of one entity, as given in their order: each the next of the one before (12.1). */
export function verifyPriceStatementChain(statements: readonly PriceStatement[]): void {

    statements.forEach((statement, index) => {
        const before = statements[index - 1];
        if (before !== undefined && !statement.follows(before))
            throw new POIError(`The price statement ${statement.sequence} of the ${statement.entityType} '${statement.entityId}' does not follow the one before!`);
    });

}


/** The statements in the order of the tree of a checkpoint (12.3, `RoamingNetworkPriceStatement.InOrder`). */
function inOrder(statements: readonly PriceStatement[]): PriceStatement[] {
    // A second signature over the same input is still one publication (12.1).
    // Keep distinct digests at the same sequence so split views remain detectable.
    const distinct = new Map<string, PriceStatement>();
    for (const statement of statements)
        distinct.set(statement.digestHex(), statement);
    return [ ...distinct.values() ].sort((left, right) =>
        ordinal(left.entityType, right.entityType) ||
        ordinal(left.entityId,   right.entityId)   ||
        left.sequence - right.sequence             ||
        ordinal(left.digestHex(), right.digestHex()));
}

/**
 * The root of the tree of the price statements a checkpoint names (12.3): in the ordinal order of their entity types and
 * identifications, then of their sequences; a leaf the 32 bytes of the digest of a statement, hashed with the identification
 * hash of the epoch of the checkpoint (11.1).
 */
export function priceStatementsRoot(statements: readonly PriceStatement[], algorithm: HashAlgorithm = 'sha256'): { root: Uint8Array, size: number } {

    return rootOfOrdered(inOrder(statements), algorithm);
}

function rootOfOrdered(ordered: readonly PriceStatement[], algorithm: HashAlgorithm): { root: Uint8Array, size: number } {

    return {
        root: merkleRootOfLeafHashes(algorithm, ordered.map(statement => leafHash(algorithm, statement.digest()))),
        size: ordered.length,
    };

}

/**
 * Checks that the given statements are those a checkpoint names (12.3), in their order: no two of one entity, in any
 * spelling, and sequence that differ - a split view - each signed before the checkpoint, and each with an algorithm of
 * the epoch of the checkpoint (11.1), as WWCP_POI3 checks them. The profiles of that epoch are the given ones, those of
 * the first epoch for a checkpoint of it.
 */
export function verifyCheckpointPriceStatements(checkpoint: Checkpoint, statements: readonly PriceStatement[], profiles?: EpochProfiles): void {
    checkCheckpointPriceStatements(checkpoint, statements, profiles);
}

/** The signing keys of a charging station operator, by the identification a price statement names as its signer. */
export type SigningKeysOf = (operatorId: string) => readonly POIPublicKey[];

/**
 * Checks the statements a checkpoint names as `CheckCheckpointPriceStatements` of WWCP_POI3 checks them (12.3), in its
 * order and words: the tree, then for each statement its roaming network, a split view, `signedAt`, the algorithm of the
 * epoch and, where the signing keys of the operators are given, its signature. Returns them in the order of the tree.
 */
export function checkCheckpointPriceStatements(checkpoint: Checkpoint, statements: readonly PriceStatement[], profiles?: EpochProfiles, signingKeysOf?: SigningKeysOf): PriceStatement[] {

    if (checkpoint.priceStatements === undefined)
        throw new POIError(`The checkpoint '${checkpoint.id}' names no price statements!`);

    const ordered = inOrder(statements);
    const { root, size } = rootOfOrdered(ordered, checkpoint.identificationHash);

    if (size !== checkpoint.priceStatements.size || !bytesEqual(root, checkpoint.priceStatements.root))
        throw new POIError(`The price statements are not those the checkpoint '${checkpoint.id}' names!`);

    const ofChains = new Map<string, string>();

    for (const statement of ordered) {

        if (statement.roamingNetworkId !== checkpoint.roamingNetworkId)
            throw new POIError(`The price statement ${statement.digestHex()} is one of the roaming network '${statement.roamingNetworkId}'!`);

        // Two of one entity and sequence, in any spelling, are a split view a checkpoint does not name.
        const chain  = `${statement.chain}#${statement.sequence}`;
        const other  = ofChains.get(chain);

        if (other !== undefined && other !== statement.digestHex())
            throw new POIError(`The checkpoint '${checkpoint.id}' names two price statements ${statement.sequence} of the ${statement.entityType} '${statement.entityId}', ${other} and ${statement.digestHex()}: a split view!`);

        ofChains.set(chain, statement.digestHex());

        if (statement.signedAt > checkpoint.createdAt)
            throw new POIError(`The price statement ${statement.digestHex()} was signed after the checkpoint '${checkpoint.id}' was made!`);

        // Signed with an algorithm of the epoch of the checkpoint (11.1, 12.3), in the words of WWCP_POI3.
        const ofEpoch = profiles ?? (checkpoint.epoch === 1 ? EpochProfiles.FIRST : undefined);

        if (ofEpoch === undefined)
            throw new POIError(`The profiles of the epoch ${checkpoint.epoch} of the checkpoint '${checkpoint.id}' are not known here!`);

        if (!ofEpoch.allowsSignatureAlgorithm(statement.algorithm))
            throw new POIError(`The signature algorithm '${statement.algorithm}' of the price statement ${statement.digestHex()} of the checkpoint '${checkpoint.id}' is not one of the epoch ${checkpoint.epoch}` +
                               (ofEpoch.signatureAlgorithms.length > 0 ? `, ${ofEpoch.signatureAlgorithms.join(', ')}!` : '!'));

        if (signingKeysOf !== undefined) {
            const error = signatureErrorOf(statement, signingKeysOf(statement.signer));
            if (error !== undefined)
                throw new POIError(`The price statement ${statement.digestHex()} of the checkpoint '${checkpoint.id}' is invalid: ${error}`);
        }

    }

    return ordered;

}

/** Why the statement does not verify with the given signing keys of its operator, as `TryVerify(SigningKeys, …)` of WWCP_POI3 words it. */
function signatureErrorOf(statement: PriceStatement, signingKeys: readonly POIPublicKey[]): string | undefined {

    const key = signingKeys.find(signingKey => signingKey.id === statement.keyId);

    if (key === undefined)
        return `The key '${statement.keyId}' of the price statement is no signing key of the charging station operator '${statement.signer}'!`;

    if (!key.isValidAt(statement.signedAt))
        return `The signing key '${statement.keyId}' of the charging station operator '${statement.signer}' is not valid at ${toTimestamp(statement.signedAt)}, when the price statement was signed!`;

    if (!key.maySign(KeyUsages.PriceStatements))
        return `The signing key '${statement.keyId}' of the charging station operator '${statement.signer}' may not sign '${KeyUsages.PriceStatements}', only ${key.usages.map(usage => `'${usage}'`).join(', ')}!`;

    try {
        verifySignature(statement.algorithm, key.key, statement.signingBytes(), statement.value);
    }
    catch (e) {
        return `The signature of the price statement is invalid: ${e instanceof Error ? e.message : String(e)}`;
    }

    return undefined;

}

/** Reads the statements of a checkpoint, as `GET ~/history/checkpoints/{checkpointId}/priceStatements` gives them. */
export const parsePriceStatements = (value: JSONValue | undefined): PriceStatement[] =>
    requireArray(value, 'The price statements').map(statement => PriceStatement.parse(statement));


/**
 * The proof that a price statement is named by a checkpoint (12.3): the statement with its index and audit path in the
 * tree of the price statements of the checkpoint. Then it was made before the checkpoint.
 */
export class PriceStatementProof {

    private constructor(
        public readonly checkpointId:    string,
        public readonly priceStatement:  PriceStatement,
        public readonly index:           number,
        public readonly size:            number,
        public readonly auditPath:       readonly Uint8Array[],
        public readonly json:            JSONObject
    ) {}


    public static parse(value: JSONValue | undefined): PriceStatementProof {

        const json          = requireObject(value, 'A proof of a price statement');
        const checkpointId  = requireString(json, 'checkpointId', 'The checkpoint of a proof of a price statement');

        checkContext(json, PRICE_STATEMENT_PROOF_CONTEXT, 'a proof of a price statement');
        onlyProperties(json, [ '@context', 'checkpointId', 'priceStatement', '@index', '@size', '@auditPath' ], 'A proof of a price statement');

        return new PriceStatementProof(
                   checkpointId,
                   PriceStatement.parse(get(json, 'priceStatement')),
                   requireInteger(json, '@index', 0, Number.MAX_SAFE_INTEGER, 'The @index of a proof of a price statement'),
                   requireInteger(json, '@size',  1, Number.MAX_SAFE_INTEGER, 'The @size of a proof of a price statement'),
                   parseAuditPath(get(json, '@auditPath'), hashAlgorithmOfIdentification(checkpointId), 'a proof of a price statement'),
                   json
               );

    }


    /**
     * Verifies the proof against a checkpoint (12.3): of this checkpoint, of the size of its tree of price statements,
     * leading to its root; the statement of its roaming network and signed before the checkpoint. The signatures the
     * checkpoint must carry and the signature of the statement are the caller's to check.
     */
    public verify(checkpoint: Checkpoint): void {

        if (checkpoint.id !== this.checkpointId)
            throw new POIError(`The proof is for the checkpoint '${this.checkpointId}', not for '${checkpoint.id}'!`);

        if (checkpoint.priceStatements === undefined)
            throw new POIError(`The checkpoint '${checkpoint.id}' names no price statements!`);

        if (checkpoint.priceStatements.size !== this.size)
            throw new POIError(`The proof is for a tree of ${this.size} price statements, the checkpoint names ${checkpoint.priceStatements.size}!`);

        if (this.priceStatement.roamingNetworkId !== checkpoint.roamingNetworkId)
            throw new POIError('The price statement is one of another roaming network!');

        const root = rootFromAuditPath(checkpoint.identificationHash, leafHash(checkpoint.identificationHash, this.priceStatement.digest()), this.index, this.size, this.auditPath);

        if (!bytesEqual(root, checkpoint.priceStatements.root))
            throw new POIError('The proof does not lead to the price statements of the checkpoint!');

        if (this.priceStatement.signedAt > checkpoint.createdAt)
            throw new POIError('The price statement was signed after the checkpoint naming it!');

    }

}

export { fromHex };
