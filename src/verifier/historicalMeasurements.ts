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
import { currentBudget, limitedList } from '../verificationBudget.ts';
import type { SignatureConstraint } from '../crypto/signature.ts';
import { traced, type VerificationTrace } from '../verificationTrace.ts';
import { onlyProperties, requireArray, requireObject, requireString } from '../common.ts';
import type { JSONValue } from '../json/value.ts';
import { ordinal } from '../json/canonical.ts';
import type { TrustAnchor } from '../proofs/trustAnchor.ts';
import { TrustContext } from '../proofs/trustContext.ts';
import { KeyStatement } from '../proofs/keyStatement.ts';
import { POIPublicKey } from '../keys.ts';
import { ChargingStationProof, type VerifiedProof } from '../proofs/stationProof.ts';
import { Checkpoint, CheckpointProof } from '../history/checkpoint.ts';
import { OperatorTrust } from './trust.ts';
import type { TrustedWitness } from './checkpoints.ts';
import { verifyMeterAssignment, type VerifyMeterKeyRequest, type VerifiedMeterKeyBinding } from './measurementKeys.ts';
import { POIError } from '../errors.ts';

/** Versioned TS-library extension, not a change to the existing Evidence wire schema. */
export const HISTORICAL_METER_EVIDENCE_CONTEXT = 'https://open.charging.cloud/contexts/wwcp/historicalMeterEvidence/v1';
export interface HistoricalMeterEvidence {
    readonly evseId: string;
    readonly versions: readonly {
        readonly proof: JSONValue;
        readonly commitProof?: JSONValue;
        readonly checkpoints: readonly { readonly checkpoint: JSONValue; readonly operator: JSONValue }[];
    }[];
}
export interface HistoricalMeterKeyBinding extends Omit<VerifiedMeterKeyBinding, 'evidence'> {
    readonly evidence: Omit<VerifiedMeterKeyBinding['evidence'], 'association'> & {
        readonly association: 'historical-attestation';
        readonly measurementTimes: readonly number[];
        readonly historicalStatementDigest: string;
        readonly attestationValidUntil: number;
    };
}
export interface HistoricalMeterVerification {
    readonly checkpointPolicy: CheckpointPolicyResult;
    readonly bindings: readonly HistoricalMeterKeyBinding[];
    readonly versions: readonly {
        readonly commitId: string;
        readonly publication: 'missing' | 'rno-checkpoint' | 'witnessed-checkpoint';
        readonly checkpointId?: string;
        readonly witnessedBy: readonly string[];
    }[];
    readonly checkedAt: number;
    readonly timeBasis: 'signed-measurement-timestamps';
    readonly independentTime: 'not-proven';
    readonly latestVersion: 'not-proven';
}
export interface HistoricalMeterPolicy {
    readonly witnesses?: readonly TrustedWitness[];
    readonly requiredWitnesses?: number;
    readonly requirePublication?: boolean;
    /** Caller-authorized compromise information, never read from the evidence bundle. */
    readonly revocations?: readonly { readonly keyId: string; readonly invalidFrom: number }[];
}

export interface CheckpointPolicyResult {
    /** Applies only to checkpoint publication, not price binding, consent or independent time. */
    readonly required: boolean;
    readonly requiredWitnesses: number;
    readonly satisfied: boolean;
}

/** A positive witness threshold always requires a checkpoint, even without requirePublication. */
export function checkpointPolicyResult(
    policy: HistoricalMeterPolicy,
    publication: 'valid' | 'missing' | 'invalid' | 'incomplete',
): CheckpointPolicyResult {
    if (policy.requirePublication !== undefined && typeof policy.requirePublication !== 'boolean')
        throw new POIError('Invalid historical publication policy', { code: 'INVALID_POLICY' });
    const { requiredWitnesses = 0 } = policy;
    if (!Number.isSafeInteger(requiredWitnesses) || requiredWitnesses < 0)
        throw new POIError('Invalid historical witness policy', { code: 'INVALID_POLICY' });
    const required = policy.requirePublication === true || requiredWitnesses > 0;
    return Object.freeze({
        required,
        requiredWitnesses,
        satisfied: publication === 'valid' || (!required && publication === 'missing'),
    });
}

export function parseHistoricalMeterEvidence(value: JSONValue): HistoricalMeterEvidence {
    const json = requireObject(value, 'Historical meter evidence');
    onlyProperties(json, ['@context', 'EVSEId', 'versions'], 'Historical meter evidence');
    if (json['@context'] !== HISTORICAL_METER_EVIDENCE_CONTEXT) throw new POIError('Unsupported historical meter evidence');
    const versions = limitedList('maxHistoricalVersions', requireArray(json['versions'], 'Historical station versions')).map(
        item => {
            const version = requireObject(item, 'A historical station version');
            onlyProperties(version, ['chargingStationProof', 'commitProof', 'checkpoints'], 'A historical station version');
            return {
                proof: requireObject(version['chargingStationProof'], 'A historical station proof'),
                ...(version['commitProof'] === undefined
                    ? {}
                    : {
                          commitProof: requireObject(version['commitProof'], 'The commit proof of a historical station version'),
                      }),
                checkpoints: (version['checkpoints'] === undefined
                    ? []
                    : limitedList('maxCheckpoints', requireArray(version['checkpoints'], 'Historical checkpoints'))
                ).map(item => {
                    const entry = requireObject(item, 'A checkpoint with its signing authority');
                    onlyProperties(entry, ['checkpoint', 'operator'], 'A historical checkpoint entry');
                    return {
                        checkpoint: requireObject(entry['checkpoint'], 'A checkpoint'),
                        operator: requireObject(entry['operator'], 'Its operator'),
                    };
                }),
            };
        },
    );
    if (versions.length === 0) throw new POIError('Historical station evidence is empty', { code: 'METER_COVERAGE_MISSING' });
    return { evseId: requireString(json, 'EVSEId'), versions };
}

export function historicalOperatorContext(
    current: TrustContext | HistoricalTrustContext,
    operator: JSONValue,
    at: number,
    trace?: VerificationTrace,
): TrustContext {
    if (current instanceof HistoricalTrustContext) current.assertActive();
    const json = requireObject(operator, 'A historical roaming network operator');
    const statement = KeyStatement.parse(json['keyStatement']);
    if (
        statement.roamingNetworkId !== current.roamingNetworkId ||
        statement.roamingNetworkOperatorId !== current.roamingNetworkOperatorId ||
        json['@id'] !== current.roamingNetworkOperatorId
    )
        throw new POIError('The historical statement belongs to another authorized network/operator', {
            code: 'TRUST_MISMATCH',
        });
    const authority = current instanceof HistoricalTrustContext ? current.authorityAt(at) : undefined;
    const anchor = authority?.authorizedAnchor ?? current.authorizedAnchor;
    const created = TrustContext.create(
        anchor,
        statement,
        {
            trustedIdentityKeyIds: anchor.keys,
            otherIdentityKeys: POIPublicKey.parseAll(json['identityKeys'], 'Historical operator identities'),
            at,
        },
        trace,
    );
    const context = TrustContext.withEpoch(created, authority?.epoch ?? current.epoch, current.epochs);
    if (authority === undefined && context.requiredConsensus < current.requiredConsensus)
        throw new POIError('Historical verification must not weaken the current local quorum', {
            code: 'TRUST_QUORUM_NOT_REACHED',
        });
    if (current instanceof HistoricalTrustContext) current.assertActive();
    return context;
}

interface HistoricalAuthority {
    readonly context: TrustContext;
    readonly from: number;
    readonly until: number;
}

/** Fresh local permission for historical verification, independent of today's statement expiry. Not persisted. */
export class HistoricalTrustContext {
    public readonly authorizedAnchor: TrustAnchor;
    public readonly roamingNetworkId: string;
    public readonly roamingNetworkOperatorId: string;
    public readonly requiredConsensus: number;
    public readonly keyStatementDigest: string;
    /** An operation deadline, not historical document validity or a lease on local trust. */
    public readonly validUntil: number;
    public readonly trustedHolders: readonly (readonly string[])[];
    public readonly epoch: TrustContext['epoch'];
    public readonly epochs: TrustContext['epochs'];
    private constructor(
        reference: TrustContext,
        public readonly evaluatedAt: number,
        private readonly clock: () => number,
        private readonly authorities: readonly HistoricalAuthority[] = [],
    ) {
        this.epoch = reference.epoch;
        this.epochs = reference.epochs;
        this.authorizedAnchor = reference.authorizedAnchor;
        this.roamingNetworkId = reference.roamingNetworkId;
        this.roamingNetworkOperatorId = reference.roamingNetworkOperatorId;
        this.requiredConsensus = reference.requiredConsensus;
        this.keyStatementDigest = reference.keyStatementDigest;
        this.trustedHolders = reference.trustedHolders;
        this.validUntil = evaluatedAt + 60000;
        Object.freeze(this);
    }
    /** Contexts must be reconstructed from current local roots and verified transition certificates, never serialized success flags. */
    public static fromVerifiedAuthorities(
        reference: TrustContext,
        authorities: readonly HistoricalAuthority[],
        now: number,
        clock: () => number = Date.now,
    ): HistoricalTrustContext {
        if (
            !Number.isFinite(now) ||
            authorities.length === 0 ||
            authorities.some(
                item =>
                    item.context.roamingNetworkId !== reference.roamingNetworkId ||
                    item.context.roamingNetworkOperatorId !== reference.roamingNetworkOperatorId ||
                    !Number.isFinite(item.from) ||
                    !(item.until > item.from),
            )
        )
            throw new POIError('Invalid historical authority lineage', { code: 'AUTHORITY_LINEAGE_INVALID' });
        const lineage = Object.freeze(authorities.map(item => Object.freeze({ ...item })));
        return new HistoricalTrustContext(reference, now, clock, lineage);
    }

    /** The caller supplies the operation clock independently of signed document timestamps. */
    public assertActive(): void {
        const at = this.clock();
        if (!Number.isFinite(at) || at < this.evaluatedAt || at >= this.validUntil)
            throw new POIError('Historical authorization is outside its operation deadline!', {
                code: 'AUTHORIZATION_DEADLINE',
            });
    }
    public authorityAt(at: number): TrustContext | undefined {
        this.assertActive();
        if (this.authorities.length === 0) return undefined;
        const matches = this.authorities.filter(item => at >= item.from && at < item.until);
        if (matches.length !== 1)
            throw new POIError('No unambiguous authorized policy covers this historical time', {
                code: 'AUTHORITY_LINEAGE_INVALID',
            });
        return matches[0]?.context;
    }
    /** A chain also needs unambiguous authority *between* signatures, including both endpoints. */
    public assertContinuousAuthority(from: number, through: number): void {
        this.assertActive();
        if (!Number.isFinite(from) || !Number.isFinite(through) || through < from || through > this.evaluatedAt)
            throw new POIError('Invalid authority review interval', { code: 'INVALID_TIME' });
        if (!this.authorities.length) return; // A single, locally pinned authority.
        currentBudget()?.ensure('maxHistoricalVersions', this.authorities.length);
        const intervals = this.authorities
            .filter(item => item.until > from && item.from <= through)
            .sort((a, b) => a.from - b.from);
        let next = from;
        for (const interval of intervals) {
            if (Math.max(interval.from, from) !== next)
                throw new POIError('Gap or overlap in historical authority', { code: 'AUTHORITY_LINEAGE_INVALID' });
            next = interval.until;
        }
        if (next <= through) throw new POIError('Incomplete historical authority', { code: 'AUTHORITY_LINEAGE_INVALID' });
    }
    public static create(
        anchor: TrustAnchor,
        reference: KeyStatement,
        options: {
            readonly trustedIdentityKeyIds: Iterable<string>;
            readonly otherIdentityKeys?: readonly POIPublicKey[];
            readonly now?: number;
            /** Defaults to Date.now. Supply a controlled clock for reproducible replay. */
            readonly clock?: () => number;
        },
        trace?: VerificationTrace,
    ): HistoricalTrustContext {
        const clock = options.clock ?? Date.now;
        const now = options.now ?? clock();
        if (!Number.isFinite(now) || reference.signedAt > now)
            throw new POIError('Invalid historical authorization/reference time', { code: 'INVALID_TIME' });
        const verified = TrustContext.create(
            anchor,
            reference,
            {
                trustedIdentityKeyIds: options.trustedIdentityKeyIds,
                ...(options.otherIdentityKeys === undefined ? {} : { otherIdentityKeys: options.otherIdentityKeys }),
                at: reference.signedAt,
            },
            trace,
        );
        return new HistoricalTrustContext(verified, now, clock);
    }
}

/** Current caller authorization and historical document validity are deliberately different clocks. */
export function verifyHistoricalMeterEvidence(
    current: TrustContext | HistoricalTrustContext,
    value: JSONValue,
    request: VerifyMeterKeyRequest & {
        readonly measurementTimes: readonly number[];
    },
    policy: HistoricalMeterPolicy = {},
    trace?: VerificationTrace,
): HistoricalMeterVerification {
    return traced(
        trace,
        'meter.history',
        () => verifyHistory(current, value, request, policy, trace),
        result => ({ evaluatedAt: result.checkedAt, inputDigest: current.keyStatementDigest }),
    );
}

type HistoricalVersion = HistoricalMeterEvidence['versions'][number] & { readonly parsed: ChargingStationProof };
type HistoricalMatch = { binding: VerifiedMeterKeyBinding; version: HistoricalVersion };
type HistoryAuthority = TrustContext | HistoricalTrustContext;
type IsRevoked = (id: string, at: number) => boolean;

function verifyHistory(
    current: TrustContext | HistoricalTrustContext,
    value: JSONValue,
    request: VerifyMeterKeyRequest & { readonly measurementTimes: readonly number[] },
    policy: HistoricalMeterPolicy,
    trace?: VerificationTrace,
): HistoricalMeterVerification {
    if (!(current instanceof TrustContext) && !(current instanceof HistoricalTrustContext))
        throw new POIError('Historical verification requires current local authorization', { code: 'TRUST_REQUIRED' });
    if (current instanceof HistoricalTrustContext) current.assertActive();
    const requirements = checkpointPolicyResult(policy, 'missing');
    for (const revocation of policy.revocations ?? [])
        if (!Number.isFinite(revocation.invalidFrom)) throw new POIError('Invalid compromise time', { code: 'INVALID_POLICY' });
    const revoked = (id: string, at: number): boolean =>
        (policy.revocations ?? []).some(item => item.keyId === id && at >= item.invalidFrom);
    const evidence = parseHistoricalMeterEvidence(value);
    if (evidence.evseId !== request.evseId)
        throw new POIError('Historical evidence belongs to another EVSE', { code: 'METER_IDENTITY_MISMATCH' });
    currentBudget()?.ensure('maxMeasurementTimes', request.measurementTimes.length);
    const times = [...new Set(request.measurementTimes)];
    if (times.length === 0 || times.some(time => !Number.isFinite(time) || time > current.evaluatedAt))
        throw new POIError('Historical verification needs finite, non-future original measurement times', {
            code: 'INVALID_TIME',
        });
    const budget = currentBudget();
    if (budget !== undefined)
        budget.ensure('maxMeterCandidates', budget.counts.meterCandidates + times.length * evidence.versions.length);
    // A profile constraint must not hide a conflicting assignment for the same time.
    const { keyAlgorithm, ...selection } = request;
    const versions = evidence.versions.map(version => ({
        ...version,
        parsed: ChargingStationProof.parse(version.proof),
    }));
    const used = new Map<string, HistoricalVersion>();
    const bindings: HistoricalMeterKeyBinding[] = [];
    for (const time of times) {
        const { binding, version } = selectHistoricalBinding(current, versions, selection, time, revoked, trace);
        if (keyAlgorithm !== undefined && binding.key.algorithm !== keyAlgorithm)
            throw new POIError('The historical meter key does not match the required algorithm', {
                code: 'METER_IDENTITY_MISMATCH',
            });
        trace?.record('meter.selection', 'valid', {
            evaluatedAt: time,
            commitId: binding.evidence.commitId,
            keyId: binding.key.canonicalId,
            inputDigest: binding.evidence.keyStatementDigest,
        });
        used.set(binding.evidence.commitId, version);
        bindings.push(
            Object.freeze({
                ...binding,
                evidence: Object.freeze({
                    ...binding.evidence,
                    verifiedAt: current.evaluatedAt,
                    validUntil: current.validUntil,
                    keyStatementDigest: current.keyStatementDigest,
                    historicalStatementDigest: binding.evidence.keyStatementDigest,
                    attestationValidUntil: binding.evidence.validUntil,
                    measurementTimes: Object.freeze([time]),
                    association: 'historical-attestation' as const,
                }),
            }),
        );
    }

    const publication = verifyHistoricalPublication(current, used, policy, requirements, trace);
    if (current instanceof HistoricalTrustContext) current.assertActive();
    trace?.record('meter.independent-time', 'not-proven');
    trace?.record('meter.latest-version', 'not-proven');
    const checkpointPolicy = publication.some(item => item.publication === 'missing')
        ? requirements
        : checkpointPolicyResult(policy, 'valid');
    return Object.freeze({
        checkpointPolicy,
        bindings: Object.freeze(bindings),
        versions: Object.freeze(publication.map(item => Object.freeze(item))),
        checkedAt: current.evaluatedAt,
        timeBasis: 'signed-measurement-timestamps',
        independentTime: 'not-proven',
        latestVersion: 'not-proven',
    });
}

// §14.2. A rejected version does not exclude other versions covering the same reading.
// A local operation deadline applies to every version and must propagate immediately.
function selectHistoricalBinding(
    current: HistoryAuthority,
    versions: readonly HistoricalVersion[],
    selection: VerifyMeterKeyRequest,
    time: number,
    revoked: IsRevoked,
    trace?: VerificationTrace,
): HistoricalMatch {
    const matches: HistoricalMatch[] = [];
    const errors: string[] = [];
    let cause: unknown;
    for (const version of versions) {
        currentBudget()?.consume('meterCandidates');
        try {
            const binding = traced(
                trace,
                'meter.candidate',
                () => {
                    const operator = version.parsed.roamingNetwork['operator'];
                    const context = historicalOperatorContext(current, operator ?? null, time, trace);
                    const assignment = verifyMeterAssignment(context, version.parsed, selection, trace);
                    checkCandidateRevocations(version, assignment.verified, assignment.binding, context, time, revoked, trace);
                    return assignment.binding;
                },
                candidate => ({ keyId: candidate.key.canonicalId }),
                trace && { evaluatedAt: time, commitId: version.parsed.commitId },
            );
            matches.push({ binding, version });
        } catch (error) {
            currentBudget()?.poll();
            if (error instanceof POIError && error.reasonCode === 'AUTHORIZATION_DEADLINE') throw error;
            cause = error;
            errors.push(error instanceof Error ? error.message : String(error));
        }
    }
    if (matches.length === 0)
        throw new POIError(`No historical EVSE/meter/key coverage at ${new Date(time).toISOString()}: ${errors.join('; ')}`, {
            code:
                errors.length === 1 && cause instanceof POIError && cause.reasonCode !== 'INVALID_DATA'
                    ? cause.reasonCode
                    : 'METER_COVERAGE_MISSING',
            cause: errors.length === 1 ? cause : undefined,
        });
    const identities = new Set(
        matches.map(({ binding }) => `${binding.meterSource}:${binding.meterId}:${binding.key.canonicalId}`),
    );
    if (identities.size !== 1)
        throw new POIError('Conflicting historical key assignments cover the same measurement time', {
            code: 'METER_ASSIGNMENT_CONFLICT',
        });
    // Equal material in several attested versions is not a search for a key that happens to verify.
    const selected = matches.sort((a, b) => ordinal(a.binding.evidence.commitId, b.binding.evidence.commitId))[0];
    if (selected === undefined) throw new POIError('Missing historical selection', { code: 'METER_COVERAGE_MISSING' });

    return selected;
}

// Attesters are evaluated at signature time, the meter and its chain at measurement time.
function checkCandidateRevocations(
    version: HistoricalVersion,
    verified: VerifiedProof,
    candidate: VerifiedMeterKeyBinding,
    context: TrustContext,
    time: number,
    revoked: IsRevoked,
    trace?: VerificationTrace,
): void {
    const operator = version.parsed.roamingNetwork['operator'];
    // Recount only certified holders unaffected by the caller's compromise information.
    const trust = OperatorTrust.fromOperatorJSON(context, requireObject(operator, 'The historical operator'));
    const holders = new Set<string>();
    for (const attestation of verified.attestations) {
        const { keyId, signedAt } = attestation;
        const certificate = trust.operator.signingKeyCertificates.find(item => item.signingKey.id === keyId);
        const holder = trust.holderOf(attestation);
        if (certificate === undefined || holder === undefined) {
            trace?.record('meter.revocation', 'ignored', { keyId, signedAt, disposition: 'unauthorized' });
            continue;
        }
        if (revoked(keyId, signedAt) || revoked(certificate.keyId, signedAt)) {
            trace?.record('meter.revocation', 'ignored', {
                keyId,
                signedAt,
                holderId: holder,
                disposition: 'revoked',
                reasonCode: 'KEY_REVOKED',
            });
            continue;
        }
        trace?.record('meter.revocation', 'valid', {
            keyId,
            signedAt,
            holderId: holder,
            disposition: holders.has(holder) ? 'duplicate' : 'counted',
        });
        holders.add(holder);
    }
    const key = candidate.key;
    const compromised =
        revoked(key.id, time) ||
        revoked(key.canonicalId, time) ||
        key.certificateThumbprints.some(thumbprint => revoked(thumbprint, time));
    const quorum = holders.size >= context.requiredConsensus;
    trace?.record('meter.revocation', compromised || !quorum ? 'invalid' : 'valid', {
        keyId: key.canonicalId,
        evaluatedAt: time,
        counted: holders.size,
        required: context.requiredConsensus,
    });
    if (!quorum || compromised)
        throw new POIError('Historical keys are affected by a caller-authorized compromise', {
            code: compromised ? 'METER_KEY_REVOKED' : 'KEY_REVOKED',
        });
}

// Only the selected commits require inclusion. All selected versions share the same history.
function verifyHistoricalPublication(
    current: HistoryAuthority,
    used: ReadonlyMap<string, HistoricalVersion>,
    policy: HistoricalMeterPolicy,
    requirements: CheckpointPolicyResult,
    trace?: VerificationTrace,
): HistoricalMeterVerification['versions'] {
    const heads = new Map<string, string>();
    const publication: HistoricalMeterVerification['versions'][number][] = [];
    for (const [commitId, version] of used) {
        if (version.commitProof === undefined) {
            trace?.record('meter.publication', 'missing', { commitId, reasonCode: 'CHECKPOINT_MISSING' });
            if (version.checkpoints.length > 0 || requirements.required)
                throw new POIError('Required historical commit inclusion evidence is missing', {
                    code: 'CHECKPOINT_MISSING',
                });
            publication.push({ commitId, publication: 'missing', witnessedBy: Object.freeze([]) });
            continue;
        }
        const proof = CheckpointProof.parse(version.commitProof);
        const entries = version.checkpoints.map(entry => ({ ...entry, parsed: Checkpoint.parse(entry.checkpoint) }));
        const entry = entries.find(item => item.parsed.id === proof.checkpointId);
        if (entry === undefined)
            throw new POIError('The checkpoint of the historical commit proof is missing', {
                code: 'CHECKPOINT_MISSING',
            });
        const checkpoint = entry.parsed;
        if (checkpoint.roamingNetworkId !== current.roamingNetworkId || checkpoint.createdAt > current.evaluatedAt)
            throw new POIError('Foreign or future historical checkpoint', { code: 'CHECKPOINT_INVALID' });
        const coordinate = `${checkpoint.epoch}:${checkpoint.sequence}`;
        if (heads.has(coordinate) && heads.get(coordinate) !== checkpoint.id)
            throw new POIError('Conflicting historical checkpoint heads', { code: 'CHECKPOINT_CONFLICT' });
        heads.set(coordinate, checkpoint.id);
        const checked = verifyAuthorizedCheckpoint(current, checkpoint, entry.operator, policy, trace);
        const witnesses = checked.witnessedBy;
        traced(
            trace,
            'checkpoint.inclusion',
            () => {
                proof.verify(checkpoint);
                version.parsed.verifyAgainstCommitProof(proof);
            },
            () => ({ commitId, checkpointId: checkpoint.id }),
        );
        trace?.record('meter.publication', 'valid', { commitId, checkpointId: checkpoint.id });
        publication.push({
            commitId,
            publication: witnesses.length > 0 ? 'witnessed-checkpoint' : 'rno-checkpoint',
            checkpointId: checkpoint.id,
            witnessedBy: Object.freeze([...witnesses]),
        });
    }

    return publication;
}

/** Shared checkpoint authority for meter and price evidence. A witness is never authorized by its own bundle. */
export function verifyAuthorizedCheckpoint(
    current: TrustContext | HistoricalTrustContext,
    checkpoint: Checkpoint,
    operator: JSONValue,
    policy: HistoricalMeterPolicy = {},
    trace?: VerificationTrace,
    constraint?: SignatureConstraint,
): AuthorizedCheckpoint {
    return traced(
        trace,
        'checkpoint.verify',
        () => authorizeCheckpoint(current, checkpoint, operator, policy, trace, constraint),
        undefined,
        trace && { checkpointId: checkpoint.id },
    );
}

interface AuthorizedCheckpoint {
    readonly checkpoint: Checkpoint;
    readonly signedBy: readonly string[];
    readonly witnessedBy: readonly string[];
}

function authorizeCheckpoint(
    current: TrustContext | HistoricalTrustContext,
    checkpoint: Checkpoint,
    operator: JSONValue,
    policy: HistoricalMeterPolicy,
    trace?: VerificationTrace,
    constraint?: SignatureConstraint,
): AuthorizedCheckpoint {
    if (!(current instanceof TrustContext) && !(current instanceof HistoricalTrustContext))
        throw new POIError('Checkpoint verification requires current local authority', { code: 'TRUST_REQUIRED' });
    if (current instanceof HistoricalTrustContext) current.assertActive();
    for (const item of policy.revocations ?? [])
        if (!Number.isFinite(item.invalidFrom))
            throw new POIError('Invalid checkpoint compromise time', { code: 'INVALID_POLICY' });
    const { requiredWitnesses = 0 } = policy;
    if (!Number.isSafeInteger(requiredWitnesses) || requiredWitnesses < 0)
        throw new POIError('Invalid checkpoint witness policy', { code: 'INVALID_POLICY' });
    if (checkpoint.roamingNetworkId !== current.roamingNetworkId || checkpoint.createdAt > current.evaluatedAt)
        throw new POIError('Foreign or future checkpoint', { code: 'CHECKPOINT_INVALID' });
    const revoked = (id: string, at: number): boolean =>
        (policy.revocations ?? []).some(item => item.keyId === id && at >= item.invalidFrom);
    const profile = current.epochs.find(epoch => epoch.number === checkpoint.epoch)?.profiles;
    if (profile === undefined)
        throw new POIError('The checkpoint epoch has no verified transition from the local policy', {
            code: 'AUTHORITY_LINEAGE_INVALID',
        });

    const holders = new Set<string>();
    const witnesses = new Set<string>();
    const witnessKeys = new Set<string>();
    let required =
        current instanceof HistoricalTrustContext
            ? (current.authorityAt(checkpoint.createdAt)?.requiredConsensus ?? current.requiredConsensus)
            : current.requiredConsensus;
    currentBudget()?.ensure('maxSignatures', checkpoint.signatures.length);
    for (const signature of checkpoint.signatures) {
        currentBudget()?.poll();
        const { keyId, signedAt } = signature;
        const witnessId = signature.role === 'witness' ? signature.signer : undefined;
        const ignore = (
            disposition: 'profile' | 'time' | 'revoked' | 'duplicate' | 'unauthorized' | 'role' | 'signature',
        ): void => trace?.record('checkpoint.signature', 'ignored', { keyId, signedAt, witnessId, disposition });

        if (!profile.allowsSignatureAlgorithm(signature.algorithm)) {
            ignore('profile');
            continue;
        }
        if (signedAt < checkpoint.createdAt || signedAt > current.evaluatedAt) {
            ignore('time');
            continue;
        }
        if (revoked(keyId, signedAt)) {
            ignore('revoked');
            continue;
        }
        try {
            if (signature.role === 'roamingNetworkOperator') {
                const context = historicalOperatorContext(current, operator, signedAt, trace);
                required = Math.max(required, context.requiredConsensus);
                const trust = OperatorTrust.fromOperatorJSON(context, operator);
                const certificate = trust.operator.signingKeyCertificates.find(item => item.signingKey.id === keyId);
                const key = trust.signingKeyOf(signature);
                const holder = trust.holderOf(signature);
                if (certificate === undefined || key === undefined || holder === undefined) {
                    ignore('unauthorized');
                    continue;
                }
                if (revoked(certificate.keyId, signedAt)) {
                    ignore('revoked');
                    continue;
                }
                checkpoint.verifySignature(signature, key);
                if (constraint && !constraint(signature, key.key)) {
                    ignore('profile');
                    continue;
                }
                trace?.record('checkpoint.signature', 'valid', {
                    keyId,
                    signedAt,
                    holderId: holder,
                    disposition: holders.has(holder) ? 'duplicate' : 'counted',
                });
                holders.add(holder);
            } else if (signature.role === 'witness') {
                const witness = policy.witnesses?.find(item => item.witness === signature.signer && item.key.id === keyId);
                if (witness?.key.maySign('party') !== true) {
                    ignore('unauthorized');
                    continue;
                }
                if (!witness.key.isValidAt(signedAt)) {
                    ignore('time');
                    continue;
                }
                if (witnessKeys.has(keyId)) {
                    ignore('duplicate');
                    continue;
                }
                checkpoint.verifySignature(signature, witness.key);
                if (constraint && !constraint(signature, witness.key.key)) {
                    ignore('profile');
                    continue;
                }
                trace?.record('checkpoint.signature', 'valid', {
                    keyId,
                    signedAt,
                    witnessId,
                    disposition: witnesses.has(witness.witness) ? 'duplicate' : 'counted',
                });
                witnesses.add(witness.witness);
                witnessKeys.add(keyId);
            } else ignore('role');
        } catch (error) {
            currentBudget()?.poll();
            if (error instanceof POIError && error.reasonCode === 'AUTHORIZATION_DEADLINE') throw error;
            ignore('signature');
        }
    }
    trace?.record('checkpoint.quorum', holders.size < required ? 'invalid' : 'valid', {
        required,
        counted: holders.size,
    });
    trace?.record('checkpoint.witnesses', witnesses.size < requiredWitnesses ? 'invalid' : 'valid', {
        required: requiredWitnesses,
        counted: witnesses.size,
    });
    if (holders.size < required || witnesses.size < requiredWitnesses)
        throw new POIError('Historical checkpoint lacks the locally required RNO/witness quorum', {
            code: holders.size < required ? 'CHECKPOINT_QUORUM_NOT_REACHED' : 'WITNESS_QUORUM_NOT_REACHED',
        });
    if (current instanceof HistoricalTrustContext) current.assertActive();
    return { checkpoint, signedBy: [...holders], witnessedBy: [...witnesses] };
}
