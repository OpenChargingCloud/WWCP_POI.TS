// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2014-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>

import { hash, isHashAlgorithm, type HashAlgorithm } from '../crypto/hash.ts';
import {
    SIGNATURE_ALGORITHMS,
    verificationKeyLength,
    type SignatureAlgorithm,
    type SignatureConstraint,
} from '../crypto/signature.ts';
import { toHex } from '../encoding/text.ts';
import { POIError, type POIErrorCode } from '../errors.ts';
import { Checkpoint } from '../history/checkpoint.ts';
import { canonicalJSONBytes } from '../json/canonical.ts';
import type { JSONValue } from '../json/value.ts';
import { TrustContext } from '../proofs/trustContext.ts';
import { currentBudget, VerificationBudget } from '../verificationBudget.ts';
import type { VerificationTrace } from '../verificationTrace.ts';
import type { ArchiveCheckpointEvidence } from './archiveRedaction.ts';
import { CheckpointEvidenceRecord, verifyCheckpointEvidenceRecord } from './checkpointEvidenceRecord.ts';
import { verifyCheckpointLine } from './checkpoints.ts';
import { HistoricalTrustContext, verifyAuthorizedCheckpoint, type HistoricalMeterPolicy } from './historicalMeasurements.ts';

/** UTC milliseconds. Creation is allowed in [from, until). Preserve by renewal strictly before renewBefore. */
export interface AlgorithmLifetime {
    readonly from: number;
    readonly until: number;
    readonly renewBefore: number;
}

export interface EvidenceChainPolicy extends Pick<HistoricalMeterPolicy, 'revocations' | 'witnesses' | 'requiredWitnesses'> {
    readonly version: string;
    readonly hashes: Partial<Record<HashAlgorithm, AlgorithmLifetime>>;
    readonly signatures: Partial<Record<SignatureAlgorithm, AlgorithmLifetime & { readonly minPublicKeyBytes: number }>>;
    /** Explicit subset for re-attestation. A checkpoint algorithm need not be allowed for renewal. */
    readonly recordAlgorithms: readonly SignatureAlgorithm[];
}

/** Independently authenticated observations, in sequence order. Never derive them from the submitted chain. */
export interface EvidenceObservation {
    readonly observedAt: number;
    readonly fullRecordSHA512: string;
}

export interface EvidenceChainEntry {
    readonly record: CheckpointEvidenceRecord | JSONValue;
    readonly operator: JSONValue;
}

export interface EvidenceSignatureDecision {
    readonly algorithm: string;
    readonly keyId: string;
    readonly signedAt: number;
    readonly publicKeyBytes: number;
    readonly result: 'eligible' | 'EVIDENCE_ALGORITHM_INVALID' | 'EVIDENCE_RENEWAL_OVERDUE' | 'EVIDENCE_KEY_TOO_SMALL';
}

interface EvidenceDecision {
    readonly hashAlgorithm: HashAlgorithm;
    readonly protectedThrough: number;
    readonly holders: readonly string[];
    readonly witnesses: readonly string[];
    readonly signatures: readonly EvidenceSignatureDecision[];
}

export interface VerifiedEvidenceChain {
    readonly policyVersion: string;
    readonly evaluatedAt: number;
    readonly checkpoints: readonly (EvidenceDecision & { readonly checkpointId: string })[];
    readonly records: readonly (EvidenceDecision &
        EvidenceObservation & {
            readonly sequence: number;
            readonly recordDigest: string;
        })[];
}

function instant(value: number): boolean {
    return Number.isSafeInteger(value) && Math.abs(value) <= 8_640_000_000_000_000;
}

function isMap(value: unknown): boolean {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function validatePolicy(policy: EvidenceChainPolicy): void {
    const lifetime = (rule: AlgorithmLifetime): boolean =>
        isMap(rule) &&
        instant(rule.from) &&
        instant(rule.until) &&
        instant(rule.renewBefore) &&
        rule.from < rule.until &&
        rule.until <= rule.renewBefore;
    const signatures: readonly string[] = SIGNATURE_ALGORITHMS;
    if (
        !isMap(policy) ||
        typeof policy.version !== 'string' ||
        !policy.version.trim() ||
        !isMap(policy.hashes) ||
        !isMap(policy.signatures) ||
        !Array.isArray(policy.recordAlgorithms) ||
        !Number.isSafeInteger(policy.requiredWitnesses ?? 0) ||
        (policy.requiredWitnesses ?? 0) < 0 ||
        policy.revocations?.some(r => !instant(r.invalidFrom) || !/^[0-9a-f]{64}$/.test(r.keyId)) === true ||
        Object.entries(policy.hashes).some(([name, rule]) => !isHashAlgorithm(name) || !lifetime(rule)) ||
        Object.entries(policy.signatures).some(
            ([name, rule]) =>
                !signatures.includes(name) ||
                !lifetime(rule) ||
                !Number.isSafeInteger(rule.minPublicKeyBytes) ||
                rule.minPublicKeyBytes < 1,
        ) ||
        policy.recordAlgorithms.length === 0 ||
        policy.recordAlgorithms.some((name: string) => !Object.hasOwn(policy.signatures, name))
    )
        throw new POIError('Invalid long-term verification policy', { code: 'INVALID_POLICY' });
}

function lifetimeFailure(
    rule: AlgorithmLifetime | undefined,
    at: number,
    through: number,
): 'EVIDENCE_ALGORITHM_INVALID' | 'EVIDENCE_RENEWAL_OVERDUE' | undefined {
    if (!rule || at < rule.from || at >= rule.until) return 'EVIDENCE_ALGORITHM_INVALID';
    if (through >= rule.renewBefore) return 'EVIDENCE_RENEWAL_OVERDUE';
    return undefined;
}

/** Apply the local lifetime policy only to authenticated signatures, before quorum counting. */
function decide(
    policy: EvidenceChainPolicy,
    algorithm: HashAlgorithm,
    createdAt: number,
    through: number,
    signedBy: number,
    verify: (constraint: SignatureConstraint) => {
        holders: readonly string[];
        witnesses: readonly string[];
    },
): EvidenceDecision {
    const failure = lifetimeFailure(
        Object.hasOwn(policy.hashes, algorithm) ? policy.hashes[algorithm] : undefined,
        createdAt,
        through,
    );
    if (failure) throw new POIError('Hash outside its permitted lifetime', { code: failure });
    const decisions: EvidenceSignatureDecision[] = [];
    const constraint: SignatureConstraint = ({ algorithm, keyId, signedAt }, key) => {
        const rule = Object.hasOwn(policy.signatures, algorithm) ? policy.signatures[algorithm as SignatureAlgorithm] : undefined;
        const publicKeyBytes = verificationKeyLength(key, algorithm);
        const result =
            signedAt > signedBy
                ? 'EVIDENCE_ALGORITHM_INVALID'
                : (lifetimeFailure(rule, signedAt, through) ??
                  (rule && publicKeyBytes < rule.minPublicKeyBytes ? 'EVIDENCE_KEY_TOO_SMALL' : 'eligible'));
        decisions.push({ algorithm, keyId, signedAt, publicKeyBytes, result });
        return result === 'eligible';
    };
    try {
        return { hashAlgorithm: algorithm, protectedThrough: through, signatures: decisions, ...verify(constraint) };
    } catch (error) {
        const denial = decisions.find(d => d.result !== 'eligible');
        if (denial && denial.result !== 'eligible' && missesQuorum(error) && reachesQuorumWithoutPolicy(verify))
            throw new POIError('Quorum failed after algorithm policy filtering', { code: denial.result, cause: error });
        throw error;
    }
}

function missesQuorum(error: unknown): error is POIError {
    return (
        error instanceof POIError &&
        (error.reasonCode === 'CHECKPOINT_QUORUM_NOT_REACHED' || error.reasonCode === 'WITNESS_QUORUM_NOT_REACHED')
    );
}

/** The policy is blamed only where the signatures it denied would have reached the quorum. The signatures that
 *  verified are taken from the signature cache of the operation; a limit it reaches ends the operation. */
function reachesQuorumWithoutPolicy(verify: (constraint: SignatureConstraint) => unknown): boolean {
    try {
        verify(() => true);
        return true;
    } catch (error) {
        if (missesQuorum(error)) return false;
        throw error;
    }
}

/** Indexed failures keep the underlying reason and the original cause available for offline review. */
export class EvidenceChainError extends POIError {
    constructor(
        public readonly stage: 'checkpoint' | 'record',
        public readonly index: number,
        cause: POIError,
    ) {
        super(`${stage} ${index}: ${cause.message}`, { cause });
        this.name = 'EvidenceChainError';
    }
}

function inspect<T>(stage: EvidenceChainError['stage'], index: number, fn: () => T): T {
    try {
        return fn();
    } catch (error) {
        if (error instanceof POIError) throw new EvidenceChainError(stage, index, error);
        throw error;
    }
}

function refuse(message: string, code: POIErrorCode = 'EVIDENCE_CHAIN_INVALID'): never {
    throw new POIError(message, { code });
}

/** Strict local replay profile for section 14.13. The context fixes the clock and the trusted authority lineage. */
export function verifyCheckpointEvidenceChain(
    authority: TrustContext | HistoricalTrustContext,
    targets: readonly ArchiveCheckpointEvidence[],
    chain: readonly EvidenceChainEntry[],
    observations: readonly EvidenceObservation[],
    policy: EvidenceChainPolicy,
    trace?: VerificationTrace,
): VerifiedEvidenceChain {
    const budget = currentBudget();
    if (!budget)
        return new VerificationBudget().run(() =>
            verifyCheckpointEvidenceChain(authority, targets, chain, observations, policy, trace),
        );
    if (!(authority instanceof TrustContext) && !(authority instanceof HistoricalTrustContext))
        refuse('Local authority required', 'TRUST_REQUIRED');
    if (authority instanceof HistoricalTrustContext) authority.assertActive();
    const evaluatedAt = authority.evaluatedAt;
    if (!instant(evaluatedAt)) refuse('Invalid evaluation instant', 'INVALID_TIME');
    budget.ensure('maxCheckpoints', targets.length);
    budget.ensure('maxHistoricalVersions', chain.length);
    validatePolicy(policy);
    if (!targets.length || !chain.length || chain.length !== observations.length)
        refuse('Expected checkpoints and one trusted observation per record');
    const inputs = Array.from(targets, (entry, i) =>
        inspect('checkpoint', i, () => {
            if (!isMap(entry)) refuse('Missing checkpoint');
            const { checkpoint, operator } = entry;
            return { checkpoint: Checkpoint.parse(checkpoint instanceof Checkpoint ? checkpoint.json : checkpoint), operator };
        }),
    );
    const parsed = inputs.map(entry => entry.checkpoint);
    verifyCheckpointLine(parsed);
    if (authority instanceof HistoricalTrustContext)
        authority.assertContinuousAuthority(
            parsed.reduce((min, cp) => Math.min(min, cp.createdAt), evaluatedAt),
            evaluatedAt,
        );
    let lastObservation = -Infinity;
    const records = Array.from(chain, (entry, i) =>
        inspect('record', i, () => {
            if (!isMap(entry)) refuse('Missing record');
            const { record, operator } = entry;
            const value = CheckpointEvidenceRecord.parse(record instanceof CheckpointEvidenceRecord ? record.json : record);
            const observation = observations[i];
            budget.ensure('maxCheckpoints', value.checkpoints.length);
            if (value.sequence !== i) refuse('Expected uninterrupted evidence starting at sequence zero');
            if (
                !observation ||
                !instant(observation.observedAt) ||
                observation.observedAt > evaluatedAt ||
                observation.observedAt < value.createdAt ||
                observation.observedAt < lastObservation ||
                toHex(hash('sha512', canonicalJSONBytes(value.json))) !== observation.fullRecordSHA512
            )
                refuse('Missing or contradictory independent observation', 'EVIDENCE_OBSERVATION_INVALID');
            lastObservation = observation.observedAt;
            return {
                record: value,
                operator,
                observedAt: observation.observedAt,
                fullRecordSHA512: observation.fullRecordSHA512,
            };
        }),
    );
    const first = records[0] ?? refuse('Missing initial record');
    const checkpoints = inputs.map(({ checkpoint: cp, operator }, i) =>
        inspect('checkpoint', i, () => {
            if (cp.createdAt > first.record.createdAt) refuse('Evidence predates the checkpoint');
            const decision = decide(
                policy,
                cp.identificationHash,
                cp.createdAt,
                first.observedAt,
                first.record.createdAt,
                constraint => {
                    const result = verifyAuthorizedCheckpoint(authority, cp, operator, policy, trace, constraint);
                    return { holders: result.signedBy, witnesses: result.witnessedBy };
                },
            );
            return { checkpointId: cp.id, ...decision };
        }),
    );
    const renewals = records.map(({ record, operator, observedAt, fullRecordSHA512 }, i) =>
        inspect('record', i, () => {
            const through = records[i + 1]?.observedAt ?? evaluatedAt;
            const decision = decide(policy, record.hashAlgorithm, record.createdAt, through, observedAt, constraint => {
                const result = verifyCheckpointEvidenceRecord(
                    authority,
                    record,
                    parsed,
                    {
                        operator,
                        previousRecord: records[i - 1]?.record,
                        policy: {
                            at: observedAt,
                            requireOperatorQuorum: true,
                            acceptedAlgorithms: policy.recordAlgorithms,
                            witnesses: policy.witnesses,
                            requiredWitnesses: policy.requiredWitnesses,
                            revocations: policy.revocations,
                        },
                    },
                    trace,
                    constraint,
                );
                return { holders: result.signedByHolders, witnesses: result.witnessedBy };
            });
            return { sequence: i, recordDigest: record.digest, observedAt, fullRecordSHA512, ...decision };
        }),
    );
    return { policyVersion: policy.version, evaluatedAt, checkpoints, records: renewals };
}
