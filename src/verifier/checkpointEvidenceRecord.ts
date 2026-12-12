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

import { traced, type VerificationTrace } from '../verificationTrace.ts';
import type { CoseKey }                                   from '@vanaheimr/cose';
import { onlyProperties, timeOf, timestampAt, toTimestamp } from '../common.ts';
import { canonicalJSONBytes, ordinal }                    from '../json/canonical.ts';
import { clone, get, isArray, isObject, without, type JSONObject, type JSONValue } from '../json/value.ts';
import { isLowerHex, toHex }                              from '../encoding/text.ts';
import { hash }                                           from '../crypto/hash.ts';
import { signatureAlgorithm, verifySignature, type SignatureConstraint } from '../crypto/signature.ts';
import { currentBudget } from '../verificationBudget.ts';
import { etagToJSON, parseETags, sameETags, type ETag }   from '../etags.ts';
import { leafHash, merkleRootOfLeafHashes }               from '../merkle.ts';
import { KeyUsages }                                      from '../keys.ts';
import { SignatureRoles }                                 from '../history/commit.ts';
import { Checkpoint }                                     from '../history/checkpoint.ts';
import { TrustContext }                                   from '../proofs/trustContext.ts';
import type { TrustAnchor }                               from '../proofs/trustAnchor.ts';
import { OperatorTrust }                                  from './trust.ts';
import type { TrustedWitness }                            from './checkpoints.ts';
import { HistoricalTrustContext, historicalOperatorContext } from './historicalMeasurements.ts';
import { POIError }                                       from '../errors.ts';


export const CHECKPOINT_EVIDENCE_RECORD_CONTEXT           = 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/checkpointEvidenceRecord/v1';
export const CHECKPOINT_EVIDENCE_RECORD_SIGNATURE_CONTEXT = 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/checkpointEvidenceRecordSignature/v1';

export type EvidenceHashAlgorithm = 'sha384' | 'sha512';


export interface CheckpointEvidenceEntry {
    readonly checkpointId:         string;
    readonly sequence:             number;
    readonly commitId:             string;
    readonly eTags:                readonly ETag[];
    readonly fullCheckpointDigest: string;
    readonly json:                 JSONObject;
}

export interface CheckpointEvidenceSignature {
    readonly role:      string;
    readonly signer?:   string;
    readonly signedAt:  number;
    readonly algorithm: string;
    readonly keyId:     string;
    readonly value:     string;
}

export interface CheckpointEvidencePolicy {
    readonly requireOperatorQuorum?: boolean;
    readonly witnesses?:             readonly TrustedWitness[];
    readonly requiredWitnesses?:     number;
    readonly at?:                    number | Date | string;
    /** Keys compromised from `invalidFrom` on: a signature by one, or certified by one, signed then or later counts for nothing. */
    readonly revocations?:           readonly { readonly keyId: string; readonly invalidFrom: number | Date | string }[];
    /**
     * The signature algorithms the verifier counts signatures of, besides the record naming them:
     * `CHECKPOINT_EVIDENCE_DEFAULT_ACCEPTED_ALGORITHMS` unless given. A verifier may accept classical algorithms explicitly,
     * as long as they are not weak; the record then proves no more than they do (14.13).
     */
    readonly acceptedAlgorithms?:    readonly string[];
}

/**
 * The signature algorithms a verifier counts signatures of on a checkpoint evidence record unless told otherwise:
 * post-quantum ones only, as a record outlives the classical algorithms it was made against (14.13).
 */
export const CHECKPOINT_EVIDENCE_DEFAULT_ACCEPTED_ALGORITHMS: readonly string[] = [ 'ML-DSA-65', 'ML-DSA-87' ];

/** The post-quantum signature algorithms, one of which the `signatureAlgorithms` of every evidence record name (14.13). */
export const CHECKPOINT_EVIDENCE_POST_QUANTUM_ALGORITHMS: readonly string[] = [ 'ML-DSA-44', 'ML-DSA-44-Ed25519', 'ML-DSA-65', 'ML-DSA-87' ];

export interface VerifiedCheckpointEvidenceRecord {
    readonly record:                CheckpointEvidenceRecord;
    readonly recordDigest:          string;
    readonly signedByHolders:       readonly string[];
    readonly witnessedBy:           readonly string[];
    readonly verifiedCheckpointIds: readonly string[];
}


function isValidPublicationId(text: string | undefined, maxLength: number): text is string {
    if (text === undefined || text.length === 0 || text.length > maxLength || text.trim() !== text)
        return false;
    for (let i = 0; i < text.length; i++)
        if (text.charCodeAt(i) < 32)
            return false;
    return true;
}

/** Whether the value is lower hex text of exactly the given length. */
function isLowerHexOf(value: JSONValue | undefined, length: number): value is string {
    return typeof value === 'string' && value.length === length && isLowerHex(value);
}

function isHexId(text: string | undefined): text is string {
    return isLowerHexOf(text, 64) || isLowerHexOf(text, 96) || isLowerHexOf(text, 128);
}

/** The text the given object names, or `undefined` where it names none or another value. */
function textOf(object: JSONObject, property: string): string | undefined {
    const value = get(object, property);
    return typeof value === 'string' ? value : undefined;
}

/** Whether the value is a JSON integer of at least the given minimum. */
function isInteger(value: JSONValue | undefined, minimum: number): value is number {
    return typeof value === 'number' && Number.isSafeInteger(value) && value >= minimum;
}

/**
 * Whether the text is absent, empty or whitespace only, as `String.IsNullOrWhiteSpace` judges it.
 * Only its `false` answer narrows: the text is then a string. Callers refuse on `true`.
 */
function isBlank(text: string | undefined): text is undefined {
    return text === undefined || text.trim() === '';
}

/** Whether the name is a canonical COSE signing algorithm. */
function isSigningAlgorithm(name: string): boolean {
    try {
        signatureAlgorithm(name);
        return true;
    }
    catch {
        return false;
    }
}


/**
 * Builds the canonical unsigned content of a `checkpointEvidenceRecord/v1` (SPECIFICATION.md 14.13).
 */
export function buildCheckpointEvidenceContent(params: {
    readonly roamingNetworkId:     string;
    readonly sourceEpoch:          number;
    readonly targetEpoch:          number;
    readonly sequence:             number;
    readonly previousRecordDigest?: string;
    readonly hashAlgorithm:        EvidenceHashAlgorithm;
    readonly signatureAlgorithms:  readonly string[];
    readonly checkpoints:          readonly (Checkpoint | JSONValue)[];
    readonly createdAt:            number | Date | string;
}): JSONObject {

    const parsedCheckpoints = params.checkpoints.map(cp => cp instanceof Checkpoint ? cp : Checkpoint.parse(cp))
                                                .sort((a, b) => a.sequence - b.sequence);
    if (parsedCheckpoints.length === 0)
        throw new POIError('A checkpoint evidence record requires at least one checkpoint!');

    const orderedAlgs = [ ...new Set(params.signatureAlgorithms) ].sort(ordinal);
    const entries: JSONObject[] = [];
    const leafHashes: Uint8Array[] = [];

    for (const cp of parsedCheckpoints) {
        const fullDigest = toHex(hash(params.hashAlgorithm, canonicalJSONBytes(cp.json)));
        const entry: JSONObject = {
            checkpointId:         cp.id,
            sequence:             cp.sequence,
            commitId:             cp.commitId,
            eTags:                cp.eTags.map(e => etagToJSON(e, 'hex')),
            fullCheckpointDigest: fullDigest,
        };
        entries.push(entry);
        leafHashes.push(leafHash(params.hashAlgorithm, canonicalJSONBytes(entry)));
    }

    const archiveRoot = toHex(merkleRootOfLeafHashes(params.hashAlgorithm, leafHashes));
    const content: JSONObject = {
        '@context':          CHECKPOINT_EVIDENCE_RECORD_CONTEXT,
        roamingNetworkId:    params.roamingNetworkId,
        sourceEpoch:         params.sourceEpoch,
        targetEpoch:         params.targetEpoch,
        sequence:            params.sequence,
        ...(params.previousRecordDigest !== undefined ? { previousRecordDigest: params.previousRecordDigest } : {}),
        hashAlgorithm:       params.hashAlgorithm,
        signatureAlgorithms: orderedAlgs,
        checkpoints:         entries,
        archiveTree: {
            '@merkleRoot': archiveRoot,
            '@size':       entries.length,
        },
        createdAt: toTimestamp(timeOf(params.createdAt)),
    };

    return content;

}

/**
 * Canonical signing input for one signature of a `checkpointEvidenceRecord/v1` (SPECIFICATION.md 14.13).
 */
export function checkpointEvidenceSigningBytes(unsignedContent: JSONObject,
                                               role:            string,
                                               signer:          string | undefined,
                                               algorithm:       string,
                                               keyId:           string,
                                               signedAt:        number | Date | string): Uint8Array {

    const payload: JSONObject = {
        '@context':     CHECKPOINT_EVIDENCE_RECORD_SIGNATURE_CONTEXT,
        role,
        ...(signer !== undefined && signer.length > 0 ? { signer } : {}),
        signedAt:       toTimestamp(timeOf(signedAt)),
        algorithm,
        keyId,
        evidenceRecord: without(unsignedContent, 'signatures'),
    };
    return canonicalJSONBytes(payload);

}


/**
 * Post-quantum / stronger-hash cryptographic evidence record re-anchoring checkpoints (SPECIFICATION.md 11.6 p. 1, 14.13).
 */
export class CheckpointEvidenceRecord {

    private cachedDigest: string | undefined;

    private constructor(
        public readonly json:                 JSONObject,
        public readonly roamingNetworkId:     string,
        public readonly sourceEpoch:          number,
        public readonly targetEpoch:          number,
        public readonly sequence:             number,
        public readonly previousRecordDigest: string | undefined,
        public readonly hashAlgorithm:        EvidenceHashAlgorithm,
        public readonly signatureAlgorithms:  readonly string[],
        public readonly checkpoints:          readonly CheckpointEvidenceEntry[],
        public readonly archiveMerkleRoot:    string,
        public readonly archiveSize:          number,
        public readonly createdAt:            number,
        public readonly signatures:           readonly CheckpointEvidenceSignature[]
    ) {}

    public get unsignedContent(): JSONObject {
        return without(this.json, 'signatures');
    }

    public get digest(): string {
        this.cachedDigest ??= toHex(hash(this.hashAlgorithm, canonicalJSONBytes(this.unsignedContent)));
        return this.cachedDigest;
    }

    public static parse(value: JSONValue | undefined): CheckpointEvidenceRecord {

        // In the order and words of WWCP_POI3.
        if (!isObject(value))
            throw new POIError('A checkpoint evidence record must be a JSON object!');

        const json = value;
        onlyProperties(json, [ '@context', 'roamingNetworkId', 'sourceEpoch', 'targetEpoch', 'sequence', 'previousRecordDigest',
                               'hashAlgorithm', 'signatureAlgorithms', 'checkpoints', 'archiveTree', 'createdAt', 'signatures' ],
                       'A checkpoint evidence record');

        if (get(json, '@context') !== CHECKPOINT_EVIDENCE_RECORD_CONTEXT)
            throw new POIError(`The JSON-LD context of a checkpoint evidence record must be '${CHECKPOINT_EVIDENCE_RECORD_CONTEXT}'!`);

        const rnId = textOf(json, 'roamingNetworkId');
        if (!isValidPublicationId(rnId, 128))
            throw new POIError('Invalid roamingNetworkId in checkpoint evidence record!');

        const sourceEpoch = get(json, 'sourceEpoch');
        const targetEpoch = get(json, 'targetEpoch');
        if (!isInteger(sourceEpoch, 1) || !isInteger(targetEpoch, 1) || sourceEpoch > 0xFFFFFFFF || targetEpoch > 0xFFFFFFFF || targetEpoch < sourceEpoch)
            throw new POIError('Invalid sourceEpoch / targetEpoch in checkpoint evidence record!');

        const sequence = get(json, 'sequence');
        if (!isInteger(sequence, 0))
            throw new POIError('Invalid sequence in checkpoint evidence record!');

        const hashAlgRaw = textOf(json, 'hashAlgorithm');
        if (hashAlgRaw !== 'sha384' && hashAlgRaw !== 'sha512')
            throw new POIError('Checkpoint evidence record hashAlgorithm must be sha384 or sha512!');

        const expectedHexLen = hashAlgRaw === 'sha384' ? 96 : 128;
        const prevToken      = get(json, 'previousRecordDigest');
        if (prevToken !== undefined && !isLowerHexOf(prevToken, expectedHexLen))
            throw new POIError('Invalid previousRecordDigest in checkpoint evidence record!');
        const prevDigest     = prevToken;

        if ((sequence === 0) !== (prevDigest === undefined))
            throw new POIError('Initial evidence record (sequence 0) omits previousRecordDigest; renewals (sequence >= 1) require it!');

        const sigAlgArr = get(json, 'signatureAlgorithms');
        if (!isArray(sigAlgArr) || sigAlgArr.length < 1 || sigAlgArr.length > 8)
            throw new POIError('Checkpoint evidence record signatureAlgorithms must hold 1 to 8 algorithms!');

        const sigAlgs: string[] = [];
        let prevAlg: string | undefined;
        for (const item of sigAlgArr) {
            if (typeof item !== 'string' || !isSigningAlgorithm(item) || (prevAlg !== undefined && ordinal(prevAlg, item) >= 0))
                throw new POIError('Checkpoint evidence record signatureAlgorithms must be strictly ordered canonical COSE signing algorithms!');
            prevAlg = item;
            sigAlgs.push(item);
        }

        if (!sigAlgs.some(algorithm => CHECKPOINT_EVIDENCE_POST_QUANTUM_ALGORITHMS.includes(algorithm)))
            throw new POIError(`Checkpoint evidence record signatureAlgorithms must name a post-quantum algorithm (${CHECKPOINT_EVIDENCE_POST_QUANTUM_ALGORITHMS.join(', ')})!`);

        const cpArr = get(json, 'checkpoints');
        if (!isArray(cpArr) || cpArr.length < 1 || cpArr.length > 1024)
            throw new POIError('Checkpoint evidence record checkpoints must hold 1 to 1024 entries!');

        const entries: CheckpointEvidenceEntry[] = [];
        const leafHashes: Uint8Array[] = [];
        let prevSeq = -1;

        for (let i = 0; i < cpArr.length; i++) {
            const eObj = cpArr[i];
            if (!isObject(eObj))
                throw new POIError(`Checkpoint evidence entry ${String(i)} must be a JSON object!`);
            onlyProperties(eObj, [ 'checkpointId', 'sequence', 'commitId', 'eTags', 'fullCheckpointDigest' ], 'A checkpoint evidence entry');

            const cpId     = textOf(eObj, 'checkpointId');
            const cmtId    = textOf(eObj, 'commitId');
            const fDig     = get(eObj, 'fullCheckpointDigest');
            const cpSeq    = get(eObj, 'sequence');
            const etagsArr = get(eObj, 'eTags');

            if (!isHexId(cpId) || !isHexId(cmtId) || !isLowerHexOf(fDig, expectedHexLen) ||
                !isInteger(cpSeq, 0) || !isArray(etagsArr) || etagsArr.length === 0)
                throw new POIError(`Invalid fields on checkpoint evidence entry ${String(i)}!`);

            if (cpSeq <= prevSeq)
                throw new POIError('Checkpoint evidence entries must be strictly ordered by checkpoint sequence!');
            prevSeq = cpSeq;

            const etags = parseETags(etagsArr, true, 'Checkpoint evidence entry eTags');

            const clonedEntry = clone(eObj);
            leafHashes.push(leafHash(hashAlgRaw, canonicalJSONBytes(clonedEntry)));
            entries.push({ checkpointId: cpId, sequence: cpSeq, commitId: cmtId, eTags: etags, fullCheckpointDigest: fDig, json: clonedEntry });
        }

        const treeObj = get(json, 'archiveTree');
        if (!isObject(treeObj))
            throw new POIError('Invalid archiveTree in checkpoint evidence record!');
        onlyProperties(treeObj, [ '@merkleRoot', '@size' ], 'An archiveTree');
        const declaredRoot = get(treeObj, '@merkleRoot');
        if (!isLowerHexOf(declaredRoot, expectedHexLen) || get(treeObj, '@size') !== cpArr.length)
            throw new POIError('Invalid archiveTree in checkpoint evidence record!');

        if (declaredRoot !== toHex(merkleRootOfLeafHashes(hashAlgRaw, leafHashes)))
            throw new POIError('Checkpoint evidence record archiveTree @merkleRoot does not match its checkpoints!');

        const createdAt = timestampAt(json, 'createdAt');
        if (createdAt === undefined)
            throw new POIError('Invalid createdAt timestamp in checkpoint evidence record!');

        const sigsArr = get(json, 'signatures');
        if (!isArray(sigsArr) || sigsArr.length < 1 || sigsArr.length > 32)
            throw new POIError('Checkpoint evidence record signatures must hold 1 to 32 entries!');

        const sigs: CheckpointEvidenceSignature[] = [];
        const seenRoleKey = new Set<string>();

        for (const sObj of sigsArr) {
            if (!isObject(sObj))
                throw new POIError('Each signature must be a JSON object!');
            onlyProperties(sObj, [ 'algorithm', 'keyId', 'role', 'signer', 'signedAt', 'value' ], 'A checkpoint evidence record signature');

            const alg         = textOf(sObj, 'algorithm');
            const keyId       = get(sObj, 'keyId');
            const role        = textOf(sObj, 'role');
            const signerToken = get(sObj, 'signer');
            const signer      = typeof signerToken === 'string' ? signerToken : undefined;
            const val         = textOf(sObj, 'value');
            const sAt         = timestampAt(sObj, 'signedAt');

            // A signature of any role and algorithm is read: one the verifier does not count is passed over when verifying (14.13).
            if (isBlank(alg) || !isLowerHexOf(keyId, 64) || isBlank(role) || isBlank(val) || sAt === undefined ||
                (signerToken !== undefined && signerToken !== null && !isValidPublicationId(signer, 128)))
                throw new POIError('Invalid signature fields on checkpoint evidence record!');

            const rk = `${keyId}\u0000${role}`;
            if (seenRoleKey.has(rk))
                throw new POIError('Duplicate (keyId, role) signature on checkpoint evidence record!');
            seenRoleKey.add(rk);

            sigs.push({
                role,
                ...(signer !== undefined ? { signer } : {}),
                signedAt:  sAt,
                algorithm: alg,
                keyId,
                value:     val,
            });
        }

        return new CheckpointEvidenceRecord(
            clone(json),
            rnId,
            sourceEpoch,
            targetEpoch,
            sequence,
            prevDigest,
            hashAlgRaw,
            sigAlgs,
            entries,
            declaredRoot,
            cpArr.length,
            createdAt,
            sigs
        );

    }

}


/**
 * Verifies a `CheckpointEvidenceRecord` against a `TrustAnchor`, `TrustContext` or `HistoricalTrustContext`, verifying
 * covered checkpoints, renewal chaining (`previousRecord`), RNO holder quorum, and trusted witness quorum (SPECIFICATION.md 14.13).
 */
export function verifyCheckpointEvidenceRecord(authority:           TrustAnchor | TrustContext | HistoricalTrustContext,
                                               recordInput:         CheckpointEvidenceRecord | JSONValue,
                                               checkpointsToVerify: readonly (Checkpoint | JSONValue)[],
                                               options: {
                                                   readonly operator?:       JSONValue;
                                                   readonly policy?:         CheckpointEvidencePolicy;
                                                   readonly previousRecord?: CheckpointEvidenceRecord | JSONValue;
                                               } = {},
                                               trace?: VerificationTrace,
                                               constraint?: SignatureConstraint): VerifiedCheckpointEvidenceRecord {
    return traced(trace, 'checkpoint.record', () => verifyRecord(authority, recordInput, checkpointsToVerify, options, trace, constraint),
                  result => ({ inputDigest: result.recordDigest, counted: result.verifiedCheckpointIds.length }));
}

function verifyRecord(authority: TrustAnchor | TrustContext | HistoricalTrustContext, recordInput: CheckpointEvidenceRecord | JSONValue,
                      checkpointsToVerify: readonly (Checkpoint | JSONValue)[],
                      options: { readonly operator?: JSONValue; readonly policy?: CheckpointEvidencePolicy;
                                 readonly previousRecord?: CheckpointEvidenceRecord | JSONValue },
                      trace?: VerificationTrace, constraint?: SignatureConstraint): VerifiedCheckpointEvidenceRecord {

    if (authority instanceof HistoricalTrustContext) authority.assertActive();
    const record = recordInput instanceof CheckpointEvidenceRecord ? recordInput : CheckpointEvidenceRecord.parse(recordInput);
    currentBudget()?.ensure('maxSignatures', record.signatures.length);
    currentBudget()?.ensure('maxCheckpoints', record.checkpoints.length);
    const policy = options.policy ?? {};

    const expectedRnId = authority instanceof TrustContext || authority instanceof HistoricalTrustContext
                             ? authority.roamingNetworkId
                             : authority.id;

    if (record.roamingNetworkId !== expectedRnId)
        throw new POIError('Checkpoint evidence record belongs to a different roaming network!');

    const evaluatedAt = policy.at !== undefined
                            ? timeOf(policy.at)
                            : authority instanceof TrustContext || authority instanceof HistoricalTrustContext
                                  ? authority.evaluatedAt
                                  : Date.now();

    if (record.createdAt > evaluatedAt)
        throw new POIError('Checkpoint evidence record createdAt is in the future!');

    // Which algorithms count is the verifier's choice, not the record's (14.13).
    const accepted = policy.acceptedAlgorithms ?? CHECKPOINT_EVIDENCE_DEFAULT_ACCEPTED_ALGORITHMS;

    if (!record.signatureAlgorithms.some(algorithm => accepted.includes(algorithm)))
        throw new POIError(`Checkpoint evidence record accepts none of the signature algorithms of the verifier (${[ ...accepted ].sort(ordinal).join(', ')})!`);

    if (record.sequence > 0) {
        if (options.previousRecord === undefined)
            throw new POIError('Renewal evidence record (sequence >= 1) requires the previous evidence record!');

        const prev = options.previousRecord instanceof CheckpointEvidenceRecord
                         ? options.previousRecord
                         : CheckpointEvidenceRecord.parse(options.previousRecord);

        // The digest of the record before in the hash algorithm of this one, as a renewal may move to a stronger one.
        // A renewal is bound to the record before by this digest, not to its sourceEpoch (14.13).
        const expectedPrevDigest = toHex(hash(record.hashAlgorithm, canonicalJSONBytes(prev.unsignedContent)));

        if (prev.roamingNetworkId       !== record.roamingNetworkId ||
            record.targetEpoch           < prev.targetEpoch         ||
            prev.sequence + 1           !== record.sequence         ||
            record.previousRecordDigest !== expectedPrevDigest      ||
            record.createdAt             < prev.createdAt)
            throw new POIError('Renewal evidence record does not validly chain from previous evidence record!', { code: 'EVIDENCE_CHAIN_INVALID' });
    }

    const parsedTargets = checkpointsToVerify.map(cp => cp instanceof Checkpoint ? cp : Checkpoint.parse(cp));
    if (parsedTargets.length === 0)
        throw new POIError('At least one checkpoint must be supplied to verify against the evidence record!', { code: 'CHECKPOINT_MISSING' });

    const entryByCpId = new Map(record.checkpoints.map(e => [ e.checkpointId, e ] as const));
    const verifiedIds: string[] = [];

    for (const cp of parsedTargets) {
        const entry = entryByCpId.get(cp.id);
        if (entry === undefined)
            throw new POIError(`Checkpoint '${cp.id}' is not bound in this checkpoint evidence record!`, { code: 'CHECKPOINT_INVALID' });

        if (cp.roamingNetworkId !== record.roamingNetworkId ||
            cp.epoch            !== record.sourceEpoch      ||
            cp.sequence         !== entry.sequence          ||
            cp.commitId         !== entry.commitId          ||
            !sameETags(entry.eTags, cp.eTags)               ||
            toHex(hash(record.hashAlgorithm, canonicalJSONBytes(cp.json))) !== entry.fullCheckpointDigest)
            throw new POIError(`Checkpoint '${cp.id}' fullCheckpointDigest mismatch in checkpoint evidence record!`, { code: 'CHECKPOINT_INVALID' });

        verifiedIds.push(cp.id);
    }

    const requireOpQuorum = policy.requireOperatorQuorum ?? true;
    const revocations     = (policy.revocations ?? []).map(r => ({ keyId: r.keyId, invalidFrom: timeOf(r.invalidFrom) }));
    const isRevoked       = (keyId: string, at: number): boolean => revocations.some(r => r.keyId === keyId && at >= r.invalidFrom);
    const witnesses       = policy.witnesses ?? [];

    const signedHolders   = new Set<string>();
    const witnessedBy     = new Set<string>();
    const witnessKeys     = new Set<string>();
    let   requiredHolders = authority instanceof TrustContext || authority instanceof HistoricalTrustContext
                                ? authority.requiredConsensus
                                : authority.minConsensus;

    const verifies = (sig: CheckpointEvidenceSignature, key: CoseKey): boolean => {
        try {
            verifySignature(sig.algorithm, key, checkpointEvidenceSigningBytes(record.unsignedContent, sig.role, sig.signer, sig.algorithm, sig.keyId, sig.signedAt), sig.value);
        }
        catch {
            currentBudget()?.poll();
            return false;
        }
        return constraint?.(sig, key) ?? true;
    };

    // Every signature that does not count is passed over without spoiling a valid quorum (14.13, 10.2): one in an algorithm
    // the record does not name or the verifier does not accept, one signed before the record was created or after it is
    // evaluated, by a revoked key, by an unknown one, one of another role, or one that does not verify.
    for (const sig of record.signatures) {
        currentBudget()?.poll();

        if (!record.signatureAlgorithms.includes(sig.algorithm) ||
            !accepted.includes(sig.algorithm)                   ||
            sig.signedAt < record.createdAt                     ||
            sig.signedAt > evaluatedAt                          ||
            isRevoked(sig.keyId, sig.signedAt))
            continue;

        if (sig.role === SignatureRoles.RoamingNetworkOperator) {

            if (options.operator === undefined)
                continue;

            // The trust in the operator when it signed.
            let trust: OperatorTrust;
            try {
                trust = authority instanceof TrustContext || authority instanceof HistoricalTrustContext
                            ? OperatorTrust.fromOperatorJSON(historicalOperatorContext(authority, options.operator, sig.signedAt, trace), options.operator, sig.signedAt)
                            : OperatorTrust.fromOperatorJSON(authority, options.operator, sig.signedAt);
            }
            catch {
                continue;
            }

            requiredHolders = Math.max(requiredHolders, trust.requiredConsensus);

            // The signer an RNO signature names is signed with it, but bound to nothing: its key and holder count (14.13).
            const cert   = trust.certificateOf(sig);
            const holder = cert === undefined ? undefined : trust.identityKeyHolders.get(cert.keyId);
            if (cert !== undefined && holder !== undefined && !isRevoked(cert.keyId, sig.signedAt) && verifies(sig, cert.signingKey.key))
                signedHolders.add(holder);

        }

        else if (sig.role === SignatureRoles.Witness) {

            const tw = witnesses.find(w => w.witness === sig.signer && w.key.id === sig.keyId);
            if (tw !== undefined && tw.key.isValidAt(sig.signedAt) && tw.key.maySign(KeyUsages.Party) && !witnessKeys.has(tw.key.id) &&
                verifies(sig, tw.key.key)) {
                witnessedBy.add(tw.witness);
                witnessKeys.add(tw.key.id);
            }

        }

    }

    trace?.record('checkpoint.quorum', !requireOpQuorum ? 'not-applicable' :
        signedHolders.size < requiredHolders ? 'invalid' : 'valid', { required: requiredHolders, counted: signedHolders.size });
    if (requireOpQuorum && signedHolders.size < requiredHolders)
        throw new POIError(`Checkpoint evidence record carries ${String(signedHolders.size)} RNO holder signature(s), requiring ${String(requiredHolders)}!`, { code: 'CHECKPOINT_QUORUM_NOT_REACHED' });

    const reqWitnesses = policy.requiredWitnesses ?? 0;
    trace?.record('checkpoint.witnesses', witnessedBy.size < reqWitnesses ? 'invalid' : 'valid',
                  { required: reqWitnesses, counted: witnessedBy.size });
    // A record neither a holder of the operator nor a trusted witness signed is refused, also where neither is required,
    // in the words of WWCP_POI3.
    if (witnessedBy.size < reqWitnesses ||
        (!requireOpQuorum && reqWitnesses === 0 && signedHolders.size === 0 && witnessedBy.size === 0))
        throw new POIError(`Checkpoint evidence record is witnessed by ${String(witnessedBy.size)} trusted witness(es), requiring ${String(reqWitnesses)}!`, { code: 'WITNESS_QUORUM_NOT_REACHED' });

    if (authority instanceof HistoricalTrustContext) authority.assertActive();
    return {
        record,
        recordDigest:          record.digest,
        signedByHolders:       [ ...signedHolders ].sort(ordinal),
        witnessedBy:           [ ...witnessedBy ].sort(ordinal),
        verifiedCheckpointIds: verifiedIds,
    };

}
