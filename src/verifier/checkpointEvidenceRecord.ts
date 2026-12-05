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

import { onlyProperties, optionalString, requireArray, requireInteger, requireObject, requireString, requireTimestamp, timeOf, toTimestamp } from '../common.ts';
import { canonicalJSONBytes, ordinal }                    from '../json/canonical.ts';
import { clone, get, without, type JSONObject, type JSONValue } from '../json/value.ts';
import { bytesEqual, isLowerHex, toHex }                  from '../encoding/text.ts';
import { hash }                                           from '../crypto/hash.ts';
import { signatureAlgorithm, verifySignature }            from '../crypto/signature.ts';
import { etagToJSON, parseETags, sameETags, type ETag }   from '../etags.ts';
import { leafHash, merkleRootOfLeafHashes, parseMerkleTreeHead } from '../merkle.ts';
import { KeyUsages }                                      from '../keys.ts';
import { SignatureRoles }                                 from '../history/commit.ts';
import { Checkpoint }                                     from '../history/checkpoint.ts';
import { RoamingNetworkOperator }                         from '../network/roamingNetwork.ts';
import type { SigningKeyCertificate }                     from '../proofs/signingKeyCertificate.ts';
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
}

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

function isHexId(text: string): boolean {
    return isLowerHex(text) && (text.length === 64 || text.length === 96 || text.length === 128);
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

        const json = requireObject(value, 'A checkpoint evidence record');
        onlyProperties(json, [ '@context', 'roamingNetworkId', 'sourceEpoch', 'targetEpoch', 'sequence', 'previousRecordDigest',
                               'hashAlgorithm', 'signatureAlgorithms', 'checkpoints', 'archiveTree', 'createdAt', 'signatures' ],
                       'A checkpoint evidence record');

        if (get(json, '@context') !== CHECKPOINT_EVIDENCE_RECORD_CONTEXT)
            throw new POIError(`The JSON-LD context of a checkpoint evidence record must be '${CHECKPOINT_EVIDENCE_RECORD_CONTEXT}'!`);

        const rnId = requireString(json, 'roamingNetworkId');
        if (!isValidPublicationId(rnId, 128))
            throw new POIError('Invalid roamingNetworkId in checkpoint evidence record!');

        const sourceEpoch = requireInteger(json, 'sourceEpoch', 1, 0xFFFFFFFF, 'sourceEpoch');
        const targetEpoch = requireInteger(json, 'targetEpoch', 1, 0xFFFFFFFF, 'targetEpoch');
        if (targetEpoch < sourceEpoch)
            throw new POIError('targetEpoch must not precede sourceEpoch!');

        const sequence = requireInteger(json, 'sequence', 0, Number.MAX_SAFE_INTEGER, 'sequence');

        const hashAlgRaw = requireString(json, 'hashAlgorithm');
        if (hashAlgRaw !== 'sha384' && hashAlgRaw !== 'sha512')
            throw new POIError('Checkpoint evidence records require a stronger hashAlgorithm (sha384 or sha512)!');

        const expectedHexLen = hashAlgRaw === 'sha384' ? 96 : 128;
        const prevDigest     = optionalString(json, 'previousRecordDigest');
        if (prevDigest !== undefined && (!isLowerHex(prevDigest) || prevDigest.length !== expectedHexLen))
            throw new POIError('Invalid previousRecordDigest in checkpoint evidence record!');

        if ((sequence === 0) !== (prevDigest === undefined))
            throw new POIError('Initial evidence record (sequence 0) omits previousRecordDigest; renewals (sequence >= 1) require it!');

        const sigAlgArr = requireArray(get(json, 'signatureAlgorithms'), 'signatureAlgorithms');
        if (sigAlgArr.length < 1 || sigAlgArr.length > 8)
            throw new POIError('Checkpoint evidence record signatureAlgorithms must hold 1 to 8 algorithms!');

        const sigAlgs: string[] = [];
        let prevAlg: string | undefined;
        for (const item of sigAlgArr) {
            if (typeof item !== 'string')
                throw new POIError('signatureAlgorithms entries must be strings!');
            signatureAlgorithm(item);
            if (prevAlg !== undefined && ordinal(prevAlg, item) >= 0)
                throw new POIError('Checkpoint evidence record signatureAlgorithms must be strictly ordered canonical COSE signing algorithms!');
            prevAlg = item;
            sigAlgs.push(item);
        }

        const cpArr = requireArray(get(json, 'checkpoints'), 'checkpoints');
        if (cpArr.length < 1 || cpArr.length > 1024)
            throw new POIError('Checkpoint evidence record checkpoints must hold 1 to 1024 entries!');

        const entries: CheckpointEvidenceEntry[] = [];
        const leafHashes: Uint8Array[] = [];
        let prevSeq = -1;

        for (let i = 0; i < cpArr.length; i++) {
            const eObj = requireObject(cpArr[i], `Checkpoint evidence entry ${String(i)}`);
            onlyProperties(eObj, [ 'checkpointId', 'sequence', 'commitId', 'eTags', 'fullCheckpointDigest' ], 'A checkpoint evidence entry');

            const cpId  = requireString(eObj, 'checkpointId');
            const cpSeq = requireInteger(eObj, 'sequence', 0, Number.MAX_SAFE_INTEGER, 'checkpoint sequence');
            const cmtId = requireString(eObj, 'commitId');
            const etags = parseETags(get(eObj, 'eTags'), true, 'Checkpoint evidence entry eTags');
            const fDig  = requireString(eObj, 'fullCheckpointDigest');

            if (!isHexId(cpId) || !isHexId(cmtId) || etags.length === 0 || !isLowerHex(fDig) || fDig.length !== expectedHexLen)
                throw new POIError(`Invalid fields on checkpoint evidence entry ${String(i)}!`);

            if (cpSeq <= prevSeq)
                throw new POIError('Checkpoint evidence entries must be strictly ordered by checkpoint sequence!');
            prevSeq = cpSeq;

            const clonedEntry = clone(eObj);
            leafHashes.push(leafHash(hashAlgRaw, canonicalJSONBytes(clonedEntry)));
            entries.push({ checkpointId: cpId, sequence: cpSeq, commitId: cmtId, eTags: etags, fullCheckpointDigest: fDig, json: clonedEntry });
        }

        const archiveHead  = parseMerkleTreeHead(get(json, 'archiveTree'), hashAlgRaw, 'The archiveTree of a checkpoint evidence record');
        const computedRoot = merkleRootOfLeafHashes(hashAlgRaw, leafHashes);
        if (archiveHead.size !== entries.length || !bytesEqual(archiveHead.root, computedRoot))
            throw new POIError('Checkpoint evidence record archiveTree @merkleRoot does not match its checkpoints!');

        const createdAt = requireTimestamp(json, 'createdAt', 'createdAt');
        const sigsArr   = requireArray(get(json, 'signatures'), 'signatures');
        if (sigsArr.length < 1 || sigsArr.length > 32)
            throw new POIError('Checkpoint evidence record signatures must hold 1 to 32 signatures!');

        const sigs: CheckpointEvidenceSignature[] = [];
        const seenRoleKey = new Set<string>();

        for (let i = 0; i < sigsArr.length; i++) {
            const sObj = requireObject(sigsArr[i], `Evidence signature ${String(i)}`);
            onlyProperties(sObj, [ 'role', 'signer', 'signedAt', 'algorithm', 'keyId', 'value' ], 'A checkpoint evidence signature');

            const role   = requireString(sObj, 'role');
            const signer = optionalString(sObj, 'signer');
            const sAt    = requireTimestamp(sObj, 'signedAt');
            const alg    = requireString(sObj, 'algorithm');
            const keyId  = requireString(sObj, 'keyId');
            const val    = requireString(sObj, 'value');

            if ((role !== SignatureRoles.RoamingNetworkOperator && role !== SignatureRoles.Witness) ||
                !sigAlgs.includes(alg) ||
                !isLowerHex(keyId) || keyId.length !== 64 ||
                val.trim() === '' ||
                (signer !== undefined && !isValidPublicationId(signer, 256)))
                throw new POIError('Invalid signature entry on checkpoint evidence record!');

            const rk = `${role}\u0000${keyId}`;
            if (seenRoleKey.has(rk))
                throw new POIError('Duplicate (role, keyId) signature in checkpoint evidence record!');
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
            toHex(archiveHead.root),
            archiveHead.size,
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
                                               } = {}): VerifiedCheckpointEvidenceRecord {

    const record = recordInput instanceof CheckpointEvidenceRecord ? recordInput : CheckpointEvidenceRecord.parse(recordInput);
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
                                  : undefined;

    if (evaluatedAt !== undefined && record.createdAt > evaluatedAt)
        throw new POIError('Checkpoint evidence record createdAt is in the future!');

    if (record.sequence > 0) {
        if (options.previousRecord === undefined)
            throw new POIError('Renewal evidence record (sequence >= 1) requires the previous evidence record!');

        const prev = options.previousRecord instanceof CheckpointEvidenceRecord
                         ? options.previousRecord
                         : CheckpointEvidenceRecord.parse(options.previousRecord);

        if (prev.roamingNetworkId       !== record.roamingNetworkId ||
            prev.sourceEpoch            !== record.sourceEpoch      ||
            record.targetEpoch           < prev.targetEpoch         ||
            prev.sequence + 1           !== record.sequence         ||
            record.previousRecordDigest !== prev.digest             ||
            record.createdAt             < prev.createdAt)
            throw new POIError('Renewal evidence record does not validly chain from previous evidence record!');
    }

    const parsedTargets = checkpointsToVerify.map(cp => cp instanceof Checkpoint ? cp : Checkpoint.parse(cp));
    if (parsedTargets.length === 0)
        throw new POIError('At least one checkpoint to verify must be supplied!');

    const entryByCpId = new Map(record.checkpoints.map(e => [ e.checkpointId, e ] as const));
    const verifiedIds: string[] = [];

    for (const cp of parsedTargets) {
        if (cp.roamingNetworkId !== record.roamingNetworkId || cp.epoch !== record.sourceEpoch)
            throw new POIError(`Checkpoint '${cp.id}' does not belong to sourceEpoch ${String(record.sourceEpoch)} of '${record.roamingNetworkId}'!`);

        const entry = entryByCpId.get(cp.id);
        if (entry === undefined)
            throw new POIError(`Checkpoint '${cp.id}' is not covered by the evidence record!`);

        if (entry.sequence !== cp.sequence || entry.commitId !== cp.commitId || !sameETags(entry.eTags, cp.eTags))
            throw new POIError(`Checkpoint '${cp.id}' metadata does not match evidence entry!`);

        const actualFullDigest = toHex(hash(record.hashAlgorithm, canonicalJSONBytes(cp.json)));
        if (actualFullDigest !== entry.fullCheckpointDigest)
            throw new POIError(`Checkpoint '${cp.id}' fullCheckpointDigest mismatch!`);

        verifiedIds.push(cp.id);
    }

    const signedHolders = new Set<string>();
    const requireOpQuorum = policy.requireOperatorQuorum ?? true;

    if (requireOpQuorum) {
        if (options.operator === undefined)
            throw new POIError('Target operator JSON is required when requireOperatorQuorum is enabled!');

        const parsedOp = RoamingNetworkOperator.parse(options.operator, expectedRnId);
        const trust    = authority instanceof TrustContext || authority instanceof HistoricalTrustContext
                             ? OperatorTrust.fromOperatorJSON(historicalOperatorContext(authority, options.operator, record.createdAt), options.operator)
                             : OperatorTrust.fromOperatorJSON(authority, options.operator, record.createdAt);

        for (const sig of record.signatures) {
            if (sig.role !== SignatureRoles.RoamingNetworkOperator)
                continue;
            if (evaluatedAt !== undefined && sig.signedAt > evaluatedAt)
                continue;
            if (sig.signer !== undefined && sig.signer !== parsedOp.id)
                continue;

            const cert = parsedOp.signingKeyCertificates.find((c: SigningKeyCertificate) =>
                c.signingKey.id === sig.keyId &&
                c.signingKey.isValidAt(sig.signedAt) &&
                c.signingKey.maySign(KeyUsages.Party)
            );
            if (cert === undefined)
                continue;

            const holder = trust.identityKeyHolders.get(cert.keyId);
            if (holder === undefined)
                continue;

            try {
                const signingBytes = checkpointEvidenceSigningBytes(record.unsignedContent, sig.role, sig.signer, sig.algorithm, sig.keyId, sig.signedAt);
                verifySignature(sig.algorithm, cert.signingKey.key, signingBytes, sig.value);
                signedHolders.add(holder);
            }
            catch {
                throw new POIError(`Invalid roamingNetworkOperator signature by '${sig.keyId}' on checkpoint evidence record!`);
            }
        }

        if (signedHolders.size < trust.requiredConsensus)
            throw new POIError(`Checkpoint evidence record carries ${String(signedHolders.size)} RNO holder signature(s), requiring ${String(trust.requiredConsensus)}!`);
    }

    const witnessedBy = new Set<string>();
    const witnesses   = policy.witnesses ?? [];

    for (const sig of record.signatures) {
        if (sig.role !== SignatureRoles.Witness)
            continue;
        if (evaluatedAt !== undefined && sig.signedAt > evaluatedAt)
            continue;

        const tw = witnesses.find(w => w.witness === sig.signer && w.key.id === sig.keyId);
        if (tw === undefined || !tw.key.isValidAt(sig.signedAt) || !tw.key.maySign(KeyUsages.Party))
            continue;

        try {
            const signingBytes = checkpointEvidenceSigningBytes(record.unsignedContent, sig.role, sig.signer, sig.algorithm, sig.keyId, sig.signedAt);
            verifySignature(sig.algorithm, tw.key.key, signingBytes, sig.value);
            witnessedBy.add(tw.witness);
        }
        catch {
            throw new POIError(`Invalid witness signature by '${sig.keyId}' on checkpoint evidence record!`);
        }
    }

    const reqWitnesses = policy.requiredWitnesses ?? 0;
    // A record neither a holder of the operator nor a trusted witness signed is refused, also where neither is required,
    // in the words of WWCP_POI3.
    if (witnessedBy.size < reqWitnesses ||
        (!requireOpQuorum && reqWitnesses === 0 && signedHolders.size === 0 && witnessedBy.size === 0))
        throw new POIError(`Checkpoint evidence record is witnessed by ${String(witnessedBy.size)} trusted witness(es), requiring ${String(reqWitnesses)}!`);

    return {
        record,
        recordDigest:          record.digest,
        signedByHolders:       [ ...signedHolders ].sort(ordinal),
        witnessedBy:           [ ...witnessedBy ].sort(ordinal),
        verifiedCheckpointIds: verifiedIds,
    };

}
