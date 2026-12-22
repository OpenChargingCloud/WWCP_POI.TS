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

import {
    checkContext,
    onlyProperties,
    optionalString,
    optionalTimestamp,
    requireArray,
    requireInteger,
    requireObject,
    requireString,
    requireTimestamp,
    timestampAt,
    toTimestamp,
    CONTEXT_PREFIX,
} from '../common.ts';
import { canonicalJSONBytes, ordinal } from '../json/canonical.ts';
import { get, isArray, isObject, without, type JSONObject, type JSONValue } from '../json/value.ts';
import { bytesEqual, isLowerHex, toHex } from '../encoding/text.ts';
import { hash, hashAlgorithmOfIdentification, type HashAlgorithm } from '../crypto/hash.ts';
import { verifySignature } from '../crypto/signature.ts';
import { leafHash, merkleRootOfLeafHashes, parseAuditPath, rootFromAuditPath } from '../merkle.ts';
import { KeyUsages, type POIPublicKey } from '../keys.ts';
import type { Checkpoint } from '../history/checkpoint.ts';
import type { SigningKeysOf } from './priceStatement.ts';
import { EpochProfiles } from '../history/epoch.ts';
import { ignoringCase } from '../network/identifications.ts';
import { evseId, exactText, operatorOf, poolId, providerId, stationId } from '../network/poiJSON.ts';
import { trimmed } from '../network/versionTexts.ts';
import { POIError } from '../errors.ts';

export const STATUS_STATEMENT_CONTEXT = CONTEXT_PREFIX + 'roamingNetwork/statusStatement/v1';
export const STATUS_RESERVATION_CONTEXT = CONTEXT_PREFIX + 'roamingNetwork/statusReservation/v1';
export const STATUS_STATEMENT_PROOF_CONTEXT = CONTEXT_PREFIX + 'roamingNetwork/statusStatementProof/v1';

/** The entities an operational status statement may cover (SPECIFICATION.md section 12.6). */
export const STATUS_STATEMENT_ENTITY_TYPES = ['ChargingPool', 'ChargingStation', 'EVSE'] as const;
export type StatusStatementEntityType = (typeof STATUS_STATEMENT_ENTITY_TYPES)[number];

/** The highest sequence of an operational status statement: 2^53 - 1. */
export const MAX_STATUS_STATEMENT_SEQUENCE = Number.MAX_SAFE_INTEGER;

const RESERVATION_PROPERTIES: readonly string[] = [
    '@context',
    'reservationId',
    'expiresAt',
    'eMobilityProviderId',
    'holderCommitment',
];
const STATEMENT_PROPERTIES: readonly string[] = [
    '@context',
    'roamingNetworkId',
    'entityType',
    'entityId',
    'status',
    'adminStatus',
    'reservation',
    'validFrom',
    'validUntil',
    'sequence',
    'previous',
    'after',
    'role',
    'signer',
    'signedAt',
    'algorithm',
    'keyId',
    'value',
];

/** Canonical operational status values of an EVSE (SPECIFICATION.md section 12.6). */
export const EVSE_STATUSES = [
    'available',
    'blocked',
    'charging',
    'doorNotClosed',
    'error',
    'inDeployment',
    'inoperative',
    'occupied',
    'offline',
    'outOfOrder',
    'outOfService',
    'pluggedIn',
    'removed',
    'reserved',
    'unavailable',
    'unknown',
    'unspecified',
    'waitingForPlugin',
] as const;

/** Canonical operational status values of a ChargingStation or ChargingPool (SPECIFICATION.md section 12.6). */
export const STATION_AND_POOL_STATUSES = [
    'available',
    'charging',
    'error',
    'inDeployment',
    'offline',
    'outOfService',
    'partialAvailable',
    'planned',
    'removed',
    'reserved',
    'unknown',
    'unspecified',
] as const;

/** Canonical administrative status values of an EVSE (SPECIFICATION.md section 12.6). */
export const EVSE_ADMIN_STATUSES = [
    'blocked',
    'inDeployment',
    'internalUse',
    'operational',
    'outOfService',
    'planned',
    'unknown',
    'unspecified',
] as const;

/** Canonical administrative status values of a ChargingStation or ChargingPool (SPECIFICATION.md section 12.6). */
export const STATION_AND_POOL_ADMIN_STATUSES = [
    'inDeployment',
    'internalUse',
    'operational',
    'outOfService',
    'planned',
    'unknown',
    'unspecified',
] as const;

/** Operational status values counting as usable (`upMs`) when `adminStatus` is absent or `"operational"` (14.11). */
export const USABLE_STATUSES = [
    'available',
    'partialAvailable',
    'charging',
    'reserved',
    'waitingForPlugin',
    'pluggedIn',
    'occupied',
] as const;

const EVSE_STATUS_SET = new Set<string>(EVSE_STATUSES);
const STATION_AND_POOL_STATUS_SET = new Set<string>(STATION_AND_POOL_STATUSES);
const EVSE_ADMIN_STATUS_SET = new Set<string>(EVSE_ADMIN_STATUSES);
const STATION_ADMIN_STATUS_SET = new Set<string>(STATION_AND_POOL_ADMIN_STATUSES);
const USABLE_STATUS_SET = new Set<string>(USABLE_STATUSES);

/**
 * The key of the chain of operational status statements of an entity (SPECIFICATION.md section 12.6): its type and its
 * identification without `*`, whitespace around it, or case, so equivalent spellings share one chain.
 */
export const statusStatementChainOf = (entityType: string, entityId: string): string =>
    `${entityType}:${ignoringCase(trimmed(entityId).replaceAll('*', ''))}`;

/** Whether `status` is a canonical operational status of `entityType`. */
export function isValidOperationalStatus(entityType: string, status: string): boolean {
    if (entityType === 'EVSE') return EVSE_STATUS_SET.has(status);
    if (entityType === 'ChargingStation' || entityType === 'ChargingPool') return STATION_AND_POOL_STATUS_SET.has(status);
    return false;
}

/** Whether `adminStatus` is a canonical administrative status of `entityType`. */
export function isValidAdminStatus(entityType: string, adminStatus: string): boolean {
    if (entityType === 'EVSE') return EVSE_ADMIN_STATUS_SET.has(adminStatus);
    if (entityType === 'ChargingStation' || entityType === 'ChargingPool') return STATION_ADMIN_STATUS_SET.has(adminStatus);
    return false;
}

/** Whether `status` and optional `adminStatus` classify an interval as usable (`"up"`) in availability audits (14.11). */
export function isUsableStatus(status: string, adminStatus?: string): boolean {
    return (adminStatus === undefined || adminStatus === 'operational') && USABLE_STATUS_SET.has(status);
}

/**
 * Privacy-preserving reservation metadata embedded in a `StatusStatement` whose `status` is `"reserved"`
 * (SPECIFICATION.md section 12.6).
 */
export class StatusReservation {
    private constructor(
        public readonly reservationId: string,
        public readonly expiresAt: number | undefined,
        public readonly eMobilityProviderId: string | undefined,
        public readonly holderCommitment: string | undefined,
        public readonly json: JSONObject,
    ) {}

    public static parse(value: JSONValue | undefined, embedded = false): StatusReservation {
        const json = requireObject(value, 'A status reservation');

        for (const property of Object.keys(json))
            if (!RESERVATION_PROPERTIES.includes(property))
                throw new POIError(`Unknown property '${property}' of a status reservation!`);

        if (get(json, '@context') !== undefined) {
            if (embedded) throw new POIError("An embedded status reservation must not carry '@context'!");
            checkContext(json, STATUS_RESERVATION_CONTEXT, 'a status reservation');
        }

        const reservationId = requireString(json, 'reservationId', 'The reservationId of a status reservation');
        if (exactText(reservationId) === undefined)
            throw new POIError('A status reservation requires a non-empty reservationId without leading or trailing whitespace!');

        // Any expiresAt not written as POI writes a timestamp is refused in one sentence, as WWCP_POI3 does.
        const expiresAt = timestampAt(json, 'expiresAt');
        if (get(json, 'expiresAt') !== undefined && expiresAt === undefined)
            throw new POIError('The expiresAt of a status reservation must be written as yyyy-MM-ddTHH:mm:ss.fffZ!');

        const rawProvider = optionalString(json, 'eMobilityProviderId', 'The eMobilityProviderId of a status reservation');
        // General party IDs retain their separator. A signed reservation requires DE-EMP form (12.6).
        if (rawProvider !== undefined && providerId(rawProvider)?.key.replace('*', '-') !== rawProvider)
            throw new POIError(
                'The eMobilityProviderId of a status reservation must be a canonical e-mobility provider identification!',
            );

        const holderCommitment = optionalString(json, 'holderCommitment', 'The holderCommitment of a status reservation');
        if (holderCommitment !== undefined && !isLowerHex(holderCommitment, 32))
            throw new POIError('The holderCommitment of a status reservation must be 64 lowercase hexadecimal digits!');

        return new StatusReservation(reservationId, expiresAt, rawProvider, holderCommitment, json);
    }
}

/**
 * An optional CPO-signed operational status statement (SPECIFICATION.md section 12.6): proves operational status,
 * optional administrative status, and optional privacy-preserving reservation commitments of a charging pool, charging
 * station or EVSE, chained per entity by `sequence` and `previous`.
 */
export class StatusStatement {
    private constructor(
        public readonly roamingNetworkId: string,
        public readonly entityType: StatusStatementEntityType,
        public readonly entityId: string,
        public readonly status: string,
        public readonly adminStatus: string | undefined,
        public readonly reservation: StatusReservation | undefined,
        public readonly validFrom: number,
        public readonly validUntil: number | undefined,
        public readonly sequence: number,
        public readonly previous: string | undefined,
        public readonly after: string | undefined,
        public readonly role: string,
        public readonly signer: string,
        public readonly signedAt: number,
        public readonly algorithm: string,
        public readonly keyId: string,
        public readonly value: string,
        /** The statement as signed and hashed: with its `@context`, as it was given. */
        public readonly json: JSONObject,
    ) {}

    public static parse(value: JSONValue | undefined): StatusStatement {
        const given = requireObject(value, 'A status statement');

        // Unknown properties first, then the context, in the order and words of WWCP_POI3.
        for (const property of Object.keys(given))
            if (!STATEMENT_PROPERTIES.includes(property))
                throw new POIError(`Unknown property '${property}' of a status statement!`);

        checkContext(given, STATUS_STATEMENT_CONTEXT, 'a status statement');

        const json = { ...given, '@context': STATUS_STATEMENT_CONTEXT };
        const roamingNetworkId = requireString(json, 'roamingNetworkId', 'The roaming network of a status statement');

        if (exactText(roamingNetworkId) === undefined)
            throw new POIError('Missing or invalid roaming network identification of the status statement!');

        const entityTypeRaw = requireString(json, 'entityType', 'The entity type of a status statement');

        if (!(STATUS_STATEMENT_ENTITY_TYPES as readonly string[]).includes(entityTypeRaw))
            throw new POIError('The entity type of a status statement must be ChargingPool, ChargingStation or EVSE!');

        const entityType = entityTypeRaw as StatusStatementEntityType;
        const entityId = requireString(json, 'entityId', 'The entity of a status statement');

        if (exactText(entityId) === undefined)
            throw new POIError(`Missing or invalid identification of the ${entityType} of the status statement!`);

        const parsedMember =
            entityType === 'ChargingPool'
                ? poolId(entityId)
                : entityType === 'ChargingStation'
                  ? stationId(entityId)
                  : evseId(entityId);

        if (parsedMember === undefined)
            throw new POIError(`Missing or invalid identification of the ${entityType} of the status statement!`);

        const expectedSigner = operatorOf(parsedMember);
        const status = get(json, 'status');

        if (typeof status !== 'string' || !isValidOperationalStatus(entityType, status))
            throw new POIError(`Missing or invalid operational status of the ${entityType} status statement!`);

        const adminStatus = optionalString(json, 'adminStatus', 'The adminStatus of a status statement');

        if (adminStatus !== undefined && !isValidAdminStatus(entityType, adminStatus))
            throw new POIError(`Invalid administrative status of the ${entityType} status statement!`);

        const rawReservation = get(json, 'reservation');
        let reservation: StatusReservation | undefined;

        if (rawReservation !== undefined) {
            if (status !== 'reserved')
                throw new POIError("A status statement may carry a reservation only when its status is 'reserved'!");
            try {
                reservation = StatusReservation.parse(rawReservation, true);
            } catch (error) {
                if (error instanceof POIError)
                    throw new POIError(`Invalid reservation of the status statement: ${error.message}`);
                throw error;
            }
        }

        const signedAt = requireTimestamp(json, 'signedAt', 'The signedAt of a status statement');
        const validFrom = requireTimestamp(json, 'validFrom', 'The validFrom of a status statement');
        const validUntil = optionalTimestamp(json, 'validUntil', 'The validUntil of a status statement');
        const sequence = get(json, 'sequence');
        const previous = optionalString(json, 'previous', 'The previous of a status statement');
        const after = optionalString(json, 'after', 'The after of a status statement');

        if (
            typeof sequence !== 'number' ||
            !Number.isSafeInteger(sequence) ||
            sequence < 0 ||
            sequence > MAX_STATUS_STATEMENT_SEQUENCE
        )
            throw new POIError('Missing or invalid sequence!');

        if (validFrom < signedAt) throw new POIError('A status statement is not valid before it was signed!');

        if (validUntil !== undefined && validUntil <= validFrom)
            throw new POIError('A status statement must be valid until after it is valid from!');

        if (reservation?.expiresAt !== undefined) {
            if (reservation.expiresAt < validFrom) throw new POIError('The reservation expiresAt must not be before validFrom!');
            if (validUntil !== undefined && reservation.expiresAt > validUntil)
                throw new POIError('The reservation expiresAt must not be after validUntil!');
        }

        if (previous !== undefined && !isLowerHex(previous, 32))
            throw new POIError('The digest of the statement before must be 64 lowercase hexadecimal digits!');

        if ((sequence === 0) !== (previous === undefined))
            throw new POIError(
                'A status statement names the digest of the one before it, unless it is the first one of its entity!',
            );

        if (after !== undefined && !isLowerHex(after, 32) && !isLowerHex(after, 48) && !isLowerHex(after, 64))
            throw new POIError('The checkpoint a status statement was made after must be a checkpoint identification!');

        // A missing role and any other one are refused in one sentence, as WWCP_POI3 does.
        if (get(json, 'role') !== 'chargingStationOperator')
            throw new POIError("A status statement is signed in the role 'chargingStationOperator'!");

        const role = 'chargingStationOperator';
        const signer = requireString(json, 'signer', 'The signer of a status statement');

        if (signer !== expectedSigner)
            throw new POIError(
                `A status statement of the ${entityType} '${entityId}' is signed by its operator '${expectedSigner}'!`,
            );

        const algorithm = requireString(json, 'algorithm', 'The algorithm of a status statement');
        const keyId = requireString(json, 'keyId', 'The keyId of a status statement');
        const sigValue = requireString(json, 'value', 'The value of a status statement');

        if (exactText(algorithm) === undefined || exactText(keyId) === undefined || sigValue.length === 0)
            throw new POIError('A status statement requires an algorithm, a key identification and a value!');

        return new StatusStatement(
            roamingNetworkId,
            entityType,
            entityId,
            status,
            adminStatus,
            reservation,
            validFrom,
            validUntil,
            sequence,
            previous,
            after,
            role,
            signer,
            signedAt,
            algorithm,
            keyId,
            sigValue,
            json,
        );
    }

    /** The signature input (12.6): the statement without `value`, with its `@context`. */
    public signingBytes(): Uint8Array {
        return canonicalJSONBytes(without(this.json, 'value'));
    }

    /** The SHA-256 digest of its signature input, `value` left out. */
    public digest(): Uint8Array {
        return hash('sha256', this.signingBytes());
    }

    public digestHex(): string {
        return toHex(this.digest());
    }

    /** The key of the chain it belongs to (`statusStatementChainOf`). */
    public get chain(): string {
        return statusStatementChainOf(this.entityType, this.entityId);
    }

    /** Whether this statement classifies its covered interval as usable (`"up"`) in availability audits (14.11). */
    public get isUsable(): boolean {
        return isUsableStatus(this.status, this.adminStatus);
    }

    /**
     * Verifies the statement against the signing keys of the operator of its entity (12.6, 14.11): of this roaming network,
     * signed by the operator its identification names, with one of its signing keys valid at `signedAt` that may sign
     * `statusStatements`.
     */
    public verify(roamingNetworkId: string, operatorId: string, signingKeys: readonly POIPublicKey[]): POIPublicKey {
        if (this.roamingNetworkId !== roamingNetworkId)
            throw new POIError(
                `The status statement is one of the roaming network '${this.roamingNetworkId}', not of '${roamingNetworkId}'!`,
            );

        if (this.signer !== operatorId)
            throw new POIError(
                `The status statement of the ${this.entityType} '${this.entityId}' is not signed by its operator '${operatorId}'!`,
            );

        const key = signingKeys.find(signingKey => signingKey.id === this.keyId);

        if (key === undefined)
            throw new POIError(`The key '${this.keyId}' is no signing key of the charging station operator '${operatorId}'!`);

        if (!key.isValidAt(this.signedAt))
            throw new POIError(
                `The signing key '${key.id}' of the charging station operator '${operatorId}' was not valid when the status statement was signed!`,
            );

        if (!key.maySign(KeyUsages.StatusStatements))
            throw new POIError(
                `The signing key '${key.id}' of the charging station operator '${operatorId}' may not sign 'statusStatements', only '${key.usages.join(', ')}'!`,
            );

        try {
            verifySignature(this.algorithm, key.key, this.signingBytes(), this.value);
        } catch (e) {
            throw new POIError(`The signature of the status statement is invalid: ${e instanceof Error ? e.message : String(e)}`);
        }

        return key;
    }

    /** Whether it is valid at the given point in time: from `validFrom`, until `validUntil` where it names one. */
    public isValidAt(time: number): boolean {
        return this.validFrom <= time && (this.validUntil === undefined || time <= this.validUntil);
    }

    /** Whether it directly follows `previous`: same entity chain, `sequence + 1`, naming its digest. */
    public follows(previous: StatusStatement): boolean {
        return this.chain === previous.chain && this.sequence === previous.sequence + 1 && this.previous === previous.digestHex();
    }
}

/** Checks a contiguous chain of status statements of one entity, in their order, with non-decreasing `validFrom` (12.6, 14.11). */
export function verifyStatusStatementChain(statements: readonly StatusStatement[]): void {
    statements.forEach((statement, index) => {
        const before = statements[index - 1];
        if (before !== undefined) {
            if (!statement.follows(before))
                throw new POIError(
                    `The status statement ${statement.sequence} of the ${statement.entityType} '${statement.entityId}' does not follow the one before!`,
                );
            if (statement.validFrom < before.validFrom)
                throw new POIError(
                    `The status statement ${statement.sequence} of the ${statement.entityType} '${statement.entityId}' has validFrom before statement ${before.sequence}!`,
                );
        }
    });
}

const inOrder = (statements: readonly StatusStatement[]): StatusStatement[] => {
    const distinct = new Map<string, StatusStatement>();
    for (const statement of statements) {
        const hex = statement.digestHex();
        if (!distinct.has(hex)) distinct.set(hex, statement);
    }
    return [...distinct.values()].sort(
        (left, right) =>
            ordinal(left.entityType, right.entityType) ||
            ordinal(left.entityId, right.entityId) ||
            left.sequence - right.sequence ||
            ordinal(left.digestHex(), right.digestHex()),
    );
};

/**
 * The root of the tree of the status statements a checkpoint names (12.6): ordered by `(entityType, entityId, sequence, digest)`,
 * each leaf the 32 bytes of the digest of a statement, hashed with the identification hash of the epoch of the checkpoint.
 */
export function statusStatementsRoot(
    statements: readonly StatusStatement[],
    algorithm: HashAlgorithm = 'sha256',
): { root: Uint8Array; size: number } {
    return rootOfOrdered(inOrder(statements), algorithm);
}

function rootOfOrdered(ordered: readonly StatusStatement[], algorithm: HashAlgorithm): { root: Uint8Array; size: number } {
    return {
        root: merkleRootOfLeafHashes(
            algorithm,
            ordered.map(statement => leafHash(algorithm, statement.digest())),
        ),
        size: ordered.length,
    };
}

/**
 * Checks that the given status statements are those a checkpoint names (12.6): no split view on one entity and sequence,
 * each signed at or before `checkpoint.createdAt`, and each with an algorithm of the epoch of the checkpoint (11.1), as
 * WWCP_POI3 checks them. The profiles of that epoch are the given ones, those of the first epoch for a checkpoint of it.
 */
export function verifyCheckpointStatusStatements(
    checkpoint: Checkpoint,
    statements: readonly StatusStatement[],
    profiles?: EpochProfiles,
): void {
    checkCheckpointStatusStatements(checkpoint, statements, profiles);
}

/**
 * Checks the statements a checkpoint names as `CheckCheckpointStatusStatements` of WWCP_POI3 checks them (12.6), in its
 * order and words: the tree, then for each statement its roaming network, a split view, `signedAt`, the algorithm of the
 * epoch and, where the signing keys of the operators are given, its signature. Returns them in the order of the tree.
 */
export function checkCheckpointStatusStatements(
    checkpoint: Checkpoint,
    statements: readonly StatusStatement[],
    profiles?: EpochProfiles,
    signingKeysOf?: SigningKeysOf,
): StatusStatement[] {
    if (checkpoint.statusStatements === undefined)
        throw new POIError(`The checkpoint '${checkpoint.id}' names no status statements!`);

    const ordered = inOrder(statements);
    const { root, size } = rootOfOrdered(ordered, checkpoint.identificationHash);

    if (size !== checkpoint.statusStatements.size || !bytesEqual(root, checkpoint.statusStatements.root))
        throw new POIError(`The status statements are not those the checkpoint '${checkpoint.id}' names!`);

    const ofChains = new Map<string, string>();

    for (const statement of ordered) {
        if (statement.roamingNetworkId !== checkpoint.roamingNetworkId)
            throw new POIError(
                `The status statement ${statement.digestHex()} is one of the roaming network '${statement.roamingNetworkId}'!`,
            );

        const chain = `${statement.chain}#${statement.sequence}`;
        const other = ofChains.get(chain);

        if (other !== undefined && other !== statement.digestHex())
            throw new POIError(
                `The checkpoint '${checkpoint.id}' names two status statements ${statement.sequence} of the ${statement.entityType} '${statement.entityId}', ${other} and ${statement.digestHex()}: a split view!`,
            );

        ofChains.set(chain, statement.digestHex());

        if (statement.signedAt > checkpoint.createdAt)
            throw new POIError(
                `The status statement ${statement.digestHex()} was signed after the checkpoint '${checkpoint.id}' was made!`,
            );

        // Signed with an algorithm of the epoch of the checkpoint (11.1, 12.6), in the words of WWCP_POI3.
        const ofEpoch = profiles ?? (checkpoint.epoch === 1 ? EpochProfiles.FIRST : undefined);

        if (ofEpoch === undefined)
            throw new POIError(
                `The profiles of the epoch ${checkpoint.epoch} of the checkpoint '${checkpoint.id}' are not known here!`,
            );

        if (!ofEpoch.allowsSignatureAlgorithm(statement.algorithm))
            throw new POIError(
                `The signature algorithm '${statement.algorithm}' of the status statement ${statement.digestHex()} of the checkpoint '${checkpoint.id}' is not one of the epoch ${checkpoint.epoch}` +
                    (ofEpoch.signatureAlgorithms.length > 0 ? `, ${ofEpoch.signatureAlgorithms.join(', ')}!` : '!'),
            );

        if (signingKeysOf !== undefined) {
            const error = signatureErrorOf(statement, signingKeysOf(statement.signer));
            if (error !== undefined)
                throw new POIError(
                    `The status statement ${statement.digestHex()} of the checkpoint '${checkpoint.id}' is invalid: ${error}`,
                );
        }
    }

    return ordered;
}

/** Why the statement does not verify with the given signing keys of its operator, as `TryVerify(SigningKeys, …)` of WWCP_POI3 words it. */
function signatureErrorOf(statement: StatusStatement, signingKeys: readonly POIPublicKey[]): string | undefined {
    const key = signingKeys.find(signingKey => signingKey.id === statement.keyId);

    if (key === undefined)
        return `The key '${statement.keyId}' of the status statement is no signing key of the charging station operator '${statement.signer}'!`;

    if (!key.isValidAt(statement.signedAt))
        return `The signing key '${statement.keyId}' of the charging station operator '${statement.signer}' is not valid at ${toTimestamp(statement.signedAt)}, when the status statement was signed!`;

    if (!key.maySign(KeyUsages.StatusStatements))
        return `The signing key '${statement.keyId}' of the charging station operator '${statement.signer}' may not sign '${KeyUsages.StatusStatements}', only ${key.usages.map(usage => `'${usage}'`).join(', ')}!`;

    const restricted = key.key.algorithm?.name;
    if (restricted !== undefined && statement.algorithm !== restricted)
        return `The signature algorithm '${statement.algorithm}' differs from the key's algorithm restriction '${restricted}'!`;

    try {
        verifySignature(statement.algorithm, key.key, statement.signingBytes(), statement.value);
    } catch (e) {
        return `The signature of the status statement is invalid: ${e instanceof Error ? e.message : String(e)}`;
    }

    return undefined;
}

/** Reads an array of status statements (or `{ "statusStatements": [ … ] }`). */
export function parseStatusStatements(value: JSONValue | undefined): StatusStatement[] {
    if (isObject(value) && isArray(get(value, 'statusStatements')))
        return (get(value, 'statusStatements') as JSONValue[]).map(item => StatusStatement.parse(item));
    return requireArray(value, 'The status statements').map(item => StatusStatement.parse(item));
}

/**
 * The proof that an operational status statement is named by a checkpoint (SPECIFICATION.md section 12.6).
 */
export class StatusStatementProof {
    private constructor(
        public readonly checkpointId: string,
        public readonly statusStatement: StatusStatement,
        public readonly index: number,
        public readonly size: number,
        public readonly auditPath: readonly Uint8Array[],
        public readonly json: JSONObject,
    ) {}

    public static parse(value: JSONValue | undefined): StatusStatementProof {
        const json = requireObject(value, 'A proof of a status statement');
        const checkpointId = requireString(json, 'checkpointId', 'The checkpoint of a proof of a status statement');

        checkContext(json, STATUS_STATEMENT_PROOF_CONTEXT, 'a proof of a status statement');
        onlyProperties(
            json,
            ['@context', 'checkpointId', 'statusStatement', '@index', '@size', '@auditPath'],
            'A proof of a status statement',
        );

        if (!isLowerHex(checkpointId) || ![64, 96, 128].includes(checkpointId.length))
            throw new POIError('Missing or invalid checkpoint identification!');

        return new StatusStatementProof(
            checkpointId,
            StatusStatement.parse(get(json, 'statusStatement')),
            requireInteger(json, '@index', 0, Number.MAX_SAFE_INTEGER, 'The @index of a proof of a status statement'),
            requireInteger(json, '@size', 1, Number.MAX_SAFE_INTEGER, 'The @size of a proof of a status statement'),
            parseAuditPath(get(json, '@auditPath'), hashAlgorithmOfIdentification(checkpointId), 'a proof of a status statement'),
            json,
        );
    }

    /** Verifies this inclusion proof against a checkpoint (12.6). */
    public verify(checkpoint: Checkpoint): void {
        if (checkpoint.id !== this.checkpointId)
            throw new POIError(`The proof is for the checkpoint '${this.checkpointId}', not for '${checkpoint.id}'!`);

        if (checkpoint.statusStatements === undefined)
            throw new POIError(`The checkpoint '${checkpoint.id}' names no status statements!`);

        if (checkpoint.statusStatements.size !== this.size)
            throw new POIError(
                `The proof is for a tree of ${this.size} status statements, the checkpoint names ${checkpoint.statusStatements.size}!`,
            );

        if (this.statusStatement.roamingNetworkId !== checkpoint.roamingNetworkId)
            throw new POIError('The status statement is one of another roaming network!');

        const root = rootFromAuditPath(
            checkpoint.identificationHash,
            leafHash(checkpoint.identificationHash, this.statusStatement.digest()),
            this.index,
            this.size,
            this.auditPath,
        );

        if (!bytesEqual(root, checkpoint.statusStatements.root))
            throw new POIError('The proof does not lead to the status statements of the checkpoint!');

        if (this.statusStatement.signedAt > checkpoint.createdAt)
            throw new POIError(
                `Status statement '${this.statusStatement.digestHex()}' was signed after checkpoint '${checkpoint.id}' was created!`,
            );
    }
}
