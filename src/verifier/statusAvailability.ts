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

import { ordinal }                              from '../json/canonical.ts';
import { timeOf, toTimestamp }                  from '../common.ts';
import { asText, get, isArray, isObject, type JSONValue } from '../json/value.ts';
import { KeyUsages, type POIPublicKey }         from '../keys.ts';
import { Checkpoint }                           from '../history/checkpoint.ts';
import { SignatureRoles }                       from '../history/commit.ts';
import { RoamingNetworkOperator }               from '../network/roamingNetwork.ts';
import { STATUS_STATEMENT_ENTITY_TYPES, StatusStatement, StatusStatementProof, verifyStatusStatementChain, type StatusStatementEntityType } from '../proofs/statusStatement.ts';
import { stationBasisOf, type VerifiedChargingStation } from './chargingStation.ts';
import type { TrustedWitness }                  from './checkpoints.ts';
import { OperatorTrust }                        from './trust.ts';
import { POIError }                             from '../errors.ts';


/** A point in time as .NET writes a UTC `DateTimeOffset` round-trip (`:O`): `2026-10-17T18:00:00.0000000+00:00`. */
function roundTripTimestamp(at: number): string {
    return toTimestamp(at).replace(/Z$/u, '0000+00:00');
}


/** Caller-authorized key compromise timestamp (`invalidFrom` inclusive). */
export interface StatusKeyRevocation {
    readonly keyId:       string;
    readonly invalidFrom: number | Date | string;
}

/** Policy options for windowed AFIR / SLA operational availability verification (SPECIFICATION.md section 14.11). */
export interface StatusAvailabilityPolicy {
    readonly minimumAvailabilityBasisPoints?: number;
    readonly requireCompleteCoverage?:        boolean;
    readonly requireCheckpoints?:             boolean;
    readonly witnesses?:                      readonly TrustedWitness[];
    readonly requiredWitnesses?:              number;
    readonly revocations?:                    readonly StatusKeyRevocation[];
}

export type StatusSegmentClassification = 'up' | 'down' | 'unknown';

/** One contiguous half-open interval `[fromMs, untilMs)` in a verified operational availability timeline (14.11). */
export interface StatusTimelineSegment {
    readonly from:             string;
    readonly until:            string;
    readonly fromMs:           number;
    readonly untilMs:          number;
    readonly durationMs:       number;
    readonly classification:   StatusSegmentClassification;
    readonly status?:          string;
    readonly adminStatus?:     string;
    readonly statementDigest?: string;
}

/** Deterministic windowed availability / AFIR uptime audit result over CPO-signed operational status statements (14.11). */
export interface VerifiedStatusAvailability {
    readonly station:                 VerifiedChargingStation;
    readonly entityType:              StatusStatementEntityType;
    readonly entityId:                string;
    readonly windowStart:             string;
    readonly windowEnd:               string;
    readonly totalMs:                 number;
    readonly upMs:                    number;
    readonly downMs:                  number;
    readonly unknownMs:               number;
    readonly availabilityBasisPoints: number;
    readonly meetsTarget:             boolean;
    readonly timeline:                readonly StatusTimelineSegment[];
    readonly checkpointIds:           readonly string[];
    readonly witnessedBy:             readonly string[];
}

/** Request parameters for `verifyStatusAvailability` (SPECIFICATION.md section 14.11). */
export interface VerifyStatusAvailabilityRequest {
    readonly station:      VerifiedChargingStation;
    readonly entityType:   string;
    readonly entityId:     string;
    readonly windowStart:  number | Date | string;
    readonly windowEnd:    number | Date | string;
    readonly statements:   JSONValue | readonly (JSONValue | StatusStatement)[];
    readonly checkpoints?: JSONValue | readonly (JSONValue | Checkpoint)[];
    readonly proofs?:      JSONValue | readonly (JSONValue | StatusStatementProof)[];
    readonly policy?:      StatusAvailabilityPolicy;
}


function isRevokedAt(revocations: readonly StatusKeyRevocation[] | undefined, keyId: string, atMs: number): boolean {
    if (revocations === undefined)
        return false;
    return revocations.some(rev => rev.keyId === keyId && atMs >= timeOf(rev.invalidFrom));
}

function readStatementList(input: JSONValue | readonly (JSONValue | StatusStatement)[]): StatusStatement[] {
    if (Array.isArray(input))
        return input.map(item => item instanceof StatusStatement ? item : StatusStatement.parse(item));
    const jsonVal = input as JSONValue;
    if (isObject(jsonVal) && isArray(get(jsonVal, 'statusStatements')))
        return (get(jsonVal, 'statusStatements') as JSONValue[]).map(item => StatusStatement.parse(item));
    throw new POIError('Status statements must be an array or { "statusStatements": [ … ] }!');
}

function readCheckpointList(input: JSONValue | readonly (JSONValue | Checkpoint)[] | undefined): Checkpoint[] {
    if (input === undefined)
        return [];
    if (Array.isArray(input))
        return input.map(item => item instanceof Checkpoint ? item : Checkpoint.parse(item));
    const jsonVal = input as JSONValue;
    if (isObject(jsonVal) && isArray(get(jsonVal, 'checkpoints')))
        return (get(jsonVal, 'checkpoints') as JSONValue[]).map(item => Checkpoint.parse(item));
    throw new POIError('Checkpoints must be an array or { "checkpoints": [ … ] }!');
}

function readProofList(input: JSONValue | readonly (JSONValue | StatusStatementProof)[] | undefined): StatusStatementProof[] {
    if (input === undefined)
        return [];
    if (Array.isArray(input))
        return input.map(item => item instanceof StatusStatementProof ? item : StatusStatementProof.parse(item));
    const jsonVal = input as JSONValue;
    if (isObject(jsonVal) && isArray(get(jsonVal, 'proofs')))
        return (get(jsonVal, 'proofs') as JSONValue[]).map(item => StatusStatementProof.parse(item));
    throw new POIError('Status statement proofs must be an array or { "proofs": [ … ] }!');
}

function verifyCheckpointForStation(station:    VerifiedChargingStation,
                                    checkpoint: Checkpoint,
                                    policy:     StatusAvailabilityPolicy): readonly string[] {

    if (checkpoint.roamingNetworkId !== station.roamingNetwork.id)
        throw new POIError(`Checkpoint '${checkpoint.id}' belongs to roaming network '${checkpoint.roamingNetworkId}', not '${station.roamingNetwork.id}'!`);

    const basis = stationBasisOf(station);
    if (basis === undefined)
        throw new POIError('The verified station has no trust anchor or trust context for checkpoint verification!');

    const operatorJSON = get(station.attested, 'operator');
    const trust        = OperatorTrust.fromOperatorJSON(basis, operatorJSON, station.verification.at);
    const rno          = RoamingNetworkOperator.parse(operatorJSON, station.roamingNetwork.id);
    const identityPool = [ ...(rno.keyStatement?.identityKeys ?? []), ...rno.identityKeys ];
    const trustedIds   = trust.trustedIdentityKeyIds;

    const signedBy    = new Set<string>();
    const witnessedBy = new Set<string>();
    const witnessKeys = new Set<string>();

    for (const signature of checkpoint.signatures) {

        if (signature.signedAt < checkpoint.createdAt ||
            isRevokedAt(policy.revocations, signature.keyId, signature.signedAt))
            continue;

        if (signature.role === SignatureRoles.RoamingNetworkOperator) {

            for (const certificate of rno.signingKeyCertificates) {
                if (certificate.signingKey.id !== signature.keyId         ||
                    !certificate.signingKey.isValidAt(signature.signedAt) ||
                    !certificate.signingKey.maySign(KeyUsages.Party)      ||
                    isRevokedAt(policy.revocations, certificate.keyId, signature.signedAt))
                    continue;

                const holder = trust.identityKeyHolders.get(certificate.keyId);
                if (holder === undefined)
                    continue;

                try {
                    certificate.verify(identityPool, trustedIds);
                    checkpoint.verifySignature(signature, certificate.signingKey);
                    signedBy.add(holder);
                    break;
                }
                catch {
                    continue;
                }
            }

            continue;

        }

        if (signature.role === SignatureRoles.Witness) {

            const witness = (policy.witnesses ?? []).find(item => item.witness === signature.signer && item.key.id === signature.keyId);
            if (witness === undefined ||
                !witness.key.isValidAt(signature.signedAt) ||
                !witness.key.maySign(KeyUsages.Party) ||
                witnessKeys.has(witness.key.id))
                continue;

            try {
                checkpoint.verifySignature(signature, witness.key);
                witnessedBy.add(witness.witness);
                witnessKeys.add(witness.key.id);
            }
            catch {
                continue;
            }

        }

    }

    if (signedBy.size < trust.requiredConsensus)
        throw new POIError(`Checkpoint '${checkpoint.id}' is signed by ${signedBy.size} holder(s) of the roaming network operator, not ${trust.requiredConsensus}!`);

    const requiredWitnesses = policy.requiredWitnesses ?? 0;
    if (witnessedBy.size < requiredWitnesses)
        throw new POIError(`Checkpoint '${checkpoint.id}' is signed by ${witnessedBy.size} trusted witness(es), not ${requiredWitnesses}!`);

    return [ ...witnessedBy ];

}


/**
 * Verifies a contiguous chain of CPO-signed operational status statements for `(entityType, entityId)` over the half-open
 * audit window `[windowStart, windowEnd)` against `station` and optional witnessed checkpoints (SPECIFICATION.md section 14.11).
 */
export function verifyStatusAvailability(request: VerifyStatusAvailabilityRequest): VerifiedStatusAvailability {

    const policy = request.policy ?? {};

    // Missing JS inputs must never fall back to the current clock via timeOf(undefined).
    const requiredTime = (value: number | Date | string | undefined): number =>
        value === undefined ? NaN : timeOf(value);

    for (const flag of [policy.requireCompleteCoverage, policy.requireCheckpoints])
        if (flag !== undefined && typeof flag !== 'boolean')
            throw new POIError('Invalid status availability policy flag', { code: 'INVALID_POLICY' });
    for (const entry of policy.revocations ?? [])
        if (!Number.isFinite(requiredTime(entry.invalidFrom)))
            throw new POIError('Invalid status compromise time', { code: 'INVALID_POLICY' });

    if (policy.minimumAvailabilityBasisPoints !== undefined &&
        (!Number.isInteger(policy.minimumAvailabilityBasisPoints) ||
         policy.minimumAvailabilityBasisPoints < 0 ||
         policy.minimumAvailabilityBasisPoints > 10_000))
        throw new POIError('minimumAvailabilityBasisPoints must be an integer between 0 and 10000!');

    if (policy.requiredWitnesses !== undefined &&
        (!Number.isInteger(policy.requiredWitnesses) || policy.requiredWitnesses < 0))
        throw new POIError('requiredWitnesses must be a non-negative integer!');

    const wStartMs = requiredTime(request.windowStart);
    const wEndMs   = requiredTime(request.windowEnd);

    if (!Number.isSafeInteger(wStartMs) || !Number.isSafeInteger(wEndMs) || !Number.isSafeInteger(wEndMs - wStartMs))
        throw new POIError('Availability requires exact integer milliseconds', { code: 'INVALID_TIME' });
    if (wEndMs <= wStartMs)
        throw new POIError('The availability audit windowEnd must be strictly after windowStart!');

    if (!(STATUS_STATEMENT_ENTITY_TYPES as readonly string[]).includes(request.entityType))
        throw new POIError(`Invalid entityType '${request.entityType}' for availability verification!`);

    const entityType = request.entityType as StatusStatementEntityType;
    const operatorId = asText(request.station.operator['@id']);
    const expectedId = entityType === 'ChargingPool'
                           ? asText(request.station.chargingPool['@id'])
                           : entityType === 'ChargingStation'
                                 ? asText(request.station.chargingStation['@id'])
                                 : request.station.evses.map(evse => asText(evse['@id'])).find(id => id === request.entityId) ?? '';

    if (expectedId.length === 0 || expectedId !== request.entityId)
        throw new POIError(`The ${entityType} '${request.entityId}' is not given in exact spelling by the verified charging station proof!`);

    const parsedStatements = readStatementList(request.statements);
    if (parsedStatements.length === 0)
        throw new POIError('At least one status statement is required for availability verification!');

    const byDigest   = new Map<string, StatusStatement>();
    const signedWith = new Map<string, POIPublicKey>();

    for (const statement of parsedStatements) {

        if (statement.roamingNetworkId !== request.station.roamingNetwork.id)
            throw new POIError(`The status statement ${statement.digestHex()} belongs to roaming network '${statement.roamingNetworkId}', not '${request.station.roamingNetwork.id}'!`);

        if (statement.entityType !== entityType || statement.entityId !== request.entityId)
            throw new POIError(`The status statement ${statement.digestHex()} targets ${statement.entityType} '${statement.entityId}', not ${entityType} '${request.entityId}'!`);

        if (isRevokedAt(policy.revocations, statement.keyId, statement.signedAt))
            throw new POIError(`The signing key '${statement.keyId}' of status statement ${statement.digestHex()} was revoked at ${roundTripTimestamp(statement.signedAt)}!`);

        const digest = statement.digestHex();
        signedWith.set(digest, statement.verify(request.station.roamingNetwork.id, operatorId, request.station.operatorSigningKeys));

        if (!byDigest.has(digest))
            byDigest.set(digest, statement);

    }

    const ordered = [ ...byDigest.values() ].sort((left, right) => left.sequence - right.sequence);

    if (new Set(ordered.map(statement => statement.sequence)).size !== ordered.length)
        throw new POIError(`Split view detected: multiple distinct status statements share one sequence for ${entityType} '${request.entityId}'!`);

    verifyStatusStatementChain(ordered);

    const checkpointList      = readCheckpointList(request.checkpoints);
    const proofList           = readProofList(request.proofs);
    const checkpointsById     = new Map<string, Checkpoint>();
    const checkpointWitnesses = new Map<string, readonly string[]>();
    const requireCheckpoints  = policy.requireCheckpoints === true || (policy.requiredWitnesses ?? 0) > 0;

    if (checkpointList.length > 0 || proofList.length > 0 || requireCheckpoints) {
        for (const checkpoint of checkpointList) {
            const witnessed = verifyCheckpointForStation(request.station, checkpoint, policy);
            checkpointsById.set(checkpoint.id, checkpoint);
            checkpointWitnesses.set(checkpoint.id, witnessed);
        }
    }

    const provenDigests     = new Set<string>();
    const usedCheckpointIds = new Set<string>();
    const usedWitnesses     = new Set<string>();

    for (const proof of proofList) {

        const digest = proof.statusStatement.digestHex();

        if (!byDigest.has(digest))
            throw new POIError(`Status statement proof references statement '${digest}', which is not part of the audited chain!`);

        const checkpoint = checkpointsById.get(proof.checkpointId);
        if (checkpoint === undefined)
            throw new POIError(`Status statement proof references checkpoint '${proof.checkpointId}', which was not supplied!`);

        proof.verify(checkpoint);

        provenDigests.add(digest);
        usedCheckpointIds.add(checkpoint.id);

        for (const witness of checkpointWitnesses.get(checkpoint.id) ?? [])
            usedWitnesses.add(witness);

    }

    if (requireCheckpoints) {
        const unproven = ordered.find(statement => !provenDigests.has(statement.digestHex()));
        if (unproven !== undefined)
            throw new POIError(`Status statement ${unproven.sequence} ('${unproven.digestHex()}') has no verified checkpoint inclusion proof!`);
    }

    const totalMs  = wEndMs - wStartMs;
    let upMs       = 0;
    let downMs     = 0;
    let unknownMs  = 0;
    let cursorMs   = wStartMs;
    const timeline: StatusTimelineSegment[] = [];

    for (let i = 0; i < ordered.length; i++) {

        const s   = ordered[i];
        if (s === undefined)
            continue;

        const key = signedWith.get(s.digestHex());
        const next = ordered[i + 1];

        let effEndMs = Number.POSITIVE_INFINITY;
        if (next !== undefined)
            effEndMs = Math.min(effEndMs, next.validFrom);
        if (s.validUntil !== undefined)
            effEndMs = Math.min(effEndMs, s.validUntil);
        if (key?.notAfter !== undefined)
            effEndMs = Math.min(effEndMs, key.notAfter);

        if (effEndMs < s.validFrom)
            effEndMs = s.validFrom;

        const segStartMs = Math.max(wStartMs, s.validFrom);
        const segEndMs   = Math.min(wEndMs,   effEndMs);

        if (segEndMs <= segStartMs)
            continue;

        if (segStartMs > cursorMs) {
            const gapMs = segStartMs - cursorMs;
            unknownMs  += gapMs;
            timeline.push({
                from:           toTimestamp(cursorMs),
                until:          toTimestamp(segStartMs),
                fromMs:         cursorMs,
                untilMs:        segStartMs,
                durationMs:     gapMs,
                classification: 'unknown',
            });
        }

        const durMs          = segEndMs - segStartMs;
        const classification: StatusSegmentClassification = s.isUsable ? 'up' : 'down';

        if (s.isUsable)
            upMs   += durMs;
        else
            downMs += durMs;

        timeline.push({
            from:            toTimestamp(segStartMs),
            until:           toTimestamp(segEndMs),
            fromMs:          segStartMs,
            untilMs:         segEndMs,
            durationMs:      durMs,
            classification,
            status:          s.status,
            ...(s.adminStatus !== undefined ? { adminStatus: s.adminStatus } : {}),
            statementDigest: s.digestHex(),
        });

        cursorMs = segEndMs;

    }

    if (cursorMs < wEndMs) {
        const gapMs = wEndMs - cursorMs;
        unknownMs  += gapMs;
        timeline.push({
            from:           toTimestamp(cursorMs),
            until:          toTimestamp(wEndMs),
            fromMs:         cursorMs,
            untilMs:        wEndMs,
            durationMs:     gapMs,
            classification: 'unknown',
        });
    }

    const availabilityBps = Number((BigInt(upMs) * 10_000n) / BigInt(totalMs));
    const targetBps       = policy.minimumAvailabilityBasisPoints ?? 0;
    const coverageOk      = policy.requireCompleteCoverage !== true || unknownMs === 0;
    const uptimeOk        = BigInt(upMs) * 10_000n >= BigInt(targetBps) * BigInt(totalMs);

    return {
        station:                 request.station,
        entityType,
        entityId:                request.entityId,
        windowStart:             toTimestamp(wStartMs),
        windowEnd:               toTimestamp(wEndMs),
        totalMs,
        upMs,
        downMs,
        unknownMs,
        availabilityBasisPoints: availabilityBps,
        meetsTarget:             coverageOk && uptimeOk,
        timeline,
        checkpointIds:           [ ...usedCheckpointIds ].sort(ordinal),
        witnessedBy:             [ ...usedWitnesses ].sort(ordinal),
    };

}
