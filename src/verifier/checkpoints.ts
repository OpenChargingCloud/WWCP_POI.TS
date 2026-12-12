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

import { currentBudget } from '../verificationBudget.ts';
import { traced, type VerificationTrace } from '../verificationTrace.ts';
import { requireArray, requireObject, requireString } from '../common.ts';
import { get, type JSONValue }             from '../json/value.ts';
import { POIPublicKey }                    from '../keys.ts';
import { SignatureRoles, type RoleSignature } from '../history/commit.ts';
import type { Checkpoint }                 from '../history/checkpoint.ts';
import type { OperatorTrust }              from './trust.ts';
import { POIError }                        from '../errors.ts';


/** A witness a verifier trusts, with its key: trusted independently of the network (10.2), e.g. by configuration. */
export interface TrustedWitness {
    readonly witness:  string;
    readonly key:      POIPublicKey;
}

/** Reads trusted witnesses, `[ { "witness": "…", "key": { "@id", "key" } }, … ]`, as example A6 publishes them. */
export function parseTrustedWitnesses(value: JSONValue): TrustedWitness[] {
    return requireArray(value, 'The trusted witnesses').map(item => {
        const json = requireObject(item, 'A trusted witness');
        return { witness: requireString(json, 'witness'), key: POIPublicKey.parse(get(json, 'key'), 'The key of a witness') };
    });
}


/** Who signed a checkpoint, of those a verifier trusts. */
export interface CheckpointSignatures {
    /** The holders of the roaming network operator whose trusted signing keys signed it. */
    readonly signedBy:      readonly string[];
    /** The trusted witnesses that signed it, each with its own key. */
    readonly witnessedBy:   readonly string[];
    /** Signatures that did not count: by untrusted keys, in another role, or invalid. */
    readonly ignored:       readonly string[];
    /**
     * The signatures that verified, in their order: those a history takes the checkpoint with (`verifyCheckpoint` of
     * `HistoryOptions`, S39), the others left out.
     */
    readonly verified:      readonly RoleSignature[];
}


/**
 * Verifies the signatures of a checkpoint a verifier requires (10.2): as the roaming network operator, by its trusted
 * signing keys of as many holders as its quorum requires; as witnesses, by the keys trusted for them, at least
 * `requiredWitnesses` of them. A signature in the role of a witness counts only by the key trusted for the witness it names;
 * signatures by keys the verifier does not trust are ignored, not refused, so that nobody blocks a checkpoint by adding one.
 */
export function verifyCheckpointSignatures(checkpoint:  Checkpoint,
                                           trust:       OperatorTrust,
                                           options:     { witnesses?: readonly TrustedWitness[], requiredWitnesses?: number } = {},
                                           trace?: VerificationTrace): CheckpointSignatures {
    return traced(trace, 'checkpoint.verify', () => checkSignatures(checkpoint, trust, options, trace),
                  undefined, trace && { checkpointId: checkpoint.id });
}

function checkSignatures(checkpoint: Checkpoint, trust: OperatorTrust,
                         options: { witnesses?: readonly TrustedWitness[], requiredWitnesses?: number },
                         trace?: VerificationTrace): CheckpointSignatures {

    if (checkpoint.roamingNetworkId !== trust.anchor.id)
        throw new POIError(`the checkpoint is one of '${checkpoint.roamingNetworkId}'`, { code: 'TRUST_MISMATCH' });

    const signedBy     = new Set<string>();
    const witnessedBy  = new Set<string>();
    const ignored:     string[] = [];
    const verified:    RoleSignature[] = [];

    currentBudget()?.ensure('maxSignatures', checkpoint.signatures.length);
    for (const signature of checkpoint.signatures) {
        currentBudget()?.poll();

        if (signature.role === SignatureRoles.RoamingNetworkOperator) {

            // Counted for the holder of the trusted identity key that certified the key, as the trust knows it.
            const key     = trust.signingKeyOf(signature);
            const holder  = trust.holderOf(signature);

            if (key === undefined || holder === undefined) {
                trace?.record('checkpoint.signature', 'ignored', { keyId: signature.keyId, disposition: 'unauthorized' });
                ignored.push(`the key '${signature.keyId}' is no signing key a trusted identity key of its holder certifies`);
                continue;
            }

            try {
                checkpoint.verifySignature(signature, key);
                trace?.record('checkpoint.signature', 'valid', {
                    keyId: signature.keyId, signedAt: signature.signedAt, holderId: holder,
                    disposition: signedBy.has(holder) ? 'duplicate' : 'counted',
                });
                signedBy.add(holder);
                verified.push(signature);
            }
            catch (e) {
                currentBudget()?.poll();
                trace?.record('checkpoint.signature', 'ignored', { keyId: signature.keyId, disposition: 'signature' });
                ignored.push(`the signature by '${signature.keyId}' is invalid: ${e instanceof Error ? e.message : String(e)}`);
            }

            continue;

        }

        if (signature.role === SignatureRoles.Witness) {

            const witness = (options.witnesses ?? []).find(item => item.witness === signature.signer && item.key.id === signature.keyId);

            if (witness === undefined) {
                trace?.record('checkpoint.signature', 'ignored', { keyId: signature.keyId, disposition: 'unauthorized' });
                ignored.push(`the witness '${signature.signer ?? ''}' with the key '${signature.keyId}' is not trusted here`);
                continue;
            }

            try {
                checkpoint.verifySignature(signature, witness.key);
                trace?.record('checkpoint.signature', 'valid', {
                    keyId: signature.keyId, signedAt: signature.signedAt, witnessId: witness.witness,
                    disposition: witnessedBy.has(witness.witness) ? 'duplicate' : 'counted',
                });
                witnessedBy.add(witness.witness);
                verified.push(signature);
            }
            catch (e) {
                currentBudget()?.poll();
                trace?.record('checkpoint.signature', 'ignored', { keyId: signature.keyId, disposition: 'signature' });
                ignored.push(`the signature of the witness '${witness.witness}' is invalid: ${e instanceof Error ? e.message : String(e)}`);
            }

            continue;

        }

        trace?.record('checkpoint.signature', 'ignored', { keyId: signature.keyId, disposition: 'role' });
        ignored.push(`a signature in the role '${signature.role}'`);

    }

    trace?.record('checkpoint.quorum', signedBy.size < trust.requiredConsensus ? 'invalid' : 'valid',
                  { required: trust.requiredConsensus, counted: signedBy.size });
    trace?.record('checkpoint.witnesses', witnessedBy.size < (options.requiredWitnesses ?? 0) ? 'invalid' : 'valid',
                  { required: options.requiredWitnesses ?? 0, counted: witnessedBy.size });
    if (signedBy.size < trust.requiredConsensus)
        throw new POIError(`the checkpoint is signed by ${signedBy.size} holder(s) of the roaming network operator only`, { code: 'CHECKPOINT_QUORUM_NOT_REACHED' });

    if (witnessedBy.size < (options.requiredWitnesses ?? 0))
        throw new POIError(`The checkpoint '${checkpoint.id}' is signed by ${witnessedBy.size} of the trusted witnesses, not by ${options.requiredWitnesses}!`, { code: 'WITNESS_QUORUM_NOT_REACHED' });

    return { signedBy: [ ...signedBy ].sort(), witnessedBy: [ ...witnessedBy ], ignored, verified };

}


/** Verifies a line of checkpoints (10.1): each of the same roaming network and epoch, one sequence more, naming the one before. */
export function verifyCheckpointLine(checkpoints: readonly Checkpoint[]): void {
    currentBudget()?.ensure('maxCheckpoints', checkpoints.length);

    checkpoints.forEach((checkpoint, index) => {

        const before = checkpoints[index - 1];

        if (before === undefined)
            return;

        if (checkpoint.roamingNetworkId !== before.roamingNetworkId || checkpoint.epoch !== before.epoch)
            throw new POIError(`The checkpoint '${checkpoint.id}' is one of another roaming network or epoch!`, { code: 'CHECKPOINT_LINE_INVALID' });

        if (checkpoint.sequence !== before.sequence + 1 || checkpoint.previousId !== before.id)
            throw new POIError(`The checkpoint '${checkpoint.id}' does not follow the checkpoint '${before.id}'!`, { code: 'CHECKPOINT_LINE_INVALID' });

        if (checkpoint.revision <= before.revision)
            throw new POIError(`The checkpoint '${checkpoint.id}' is of an earlier revision than the one before!`, { code: 'CHECKPOINT_LINE_INVALID' });

    });

}
