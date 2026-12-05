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

import { onlyProperties, requireArray, requireInteger, requireObject, requireString, requireTimestamp, timeOf, toTimestamp } from '../common.ts';
import { canonicalJSON, canonicalJSONBytes, ordinal }     from '../json/canonical.ts';
import { clone, get, without, type JSONObject, type JSONValue } from '../json/value.ts';
import { isLowerHex, toHex }                              from '../encoding/text.ts';
import { hash }                                           from '../crypto/hash.ts';
import { verifySignature }                                from '../crypto/signature.ts';
import { parseETags, sameETags, type ETag }               from '../etags.ts';
import { KeyUsages, type POIPublicKey }                   from '../keys.ts';
import { Commit, SignatureRoles }                         from '../history/commit.ts';
import { Checkpoint }                                     from '../history/checkpoint.ts';
import { parseEpoch, sameEpoch, type Epoch }              from '../history/epoch.ts';
import { RoamingNetwork, RoamingNetworkOperator }         from '../network/roamingNetwork.ts';
import { TrustAnchor }                                    from '../proofs/trustAnchor.ts';
import { TrustContext }                                   from '../proofs/trustContext.ts';
import { publicPublicationURL }                           from './pricePublication.ts';
import { trustPolicyId }                                  from './trustTransitions.ts';
import { POIError }                                       from '../errors.ts';


export const EPOCH_RECOVERY_CONTEXT = 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/epochRecovery/v1';


export interface EpochRecoveryAnchorRef {
    readonly checkpointId: string;
    readonly sequence:     number;
    readonly commitId:     string;
    readonly revision:     number;
    readonly eTags:        readonly ETag[];
}

export interface SurvivingHolderSignature {
    readonly algorithm: string;
    readonly keyId:     string;
    readonly value:     string;
}

export interface RecoveryWitnessSignature {
    readonly witness:   string;
    readonly algorithm: string;
    readonly keyId:     string;
    readonly signedAt:  number;
    readonly value:     string;
}

export interface RecoveryTrustedWitness {
    readonly witness:       string;
    readonly key:           POIPublicKey;
    readonly organization?: string;
}

export interface EpochRecoveryPolicy {
    readonly witnesses:                 readonly RecoveryTrustedWitness[];
    readonly oldIdentityKeys?:          readonly POIPublicKey[];
    readonly requiredAnchorWitnesses?:  number;
    readonly requiredRecoveryWitnesses?: number;
    readonly requiredSurvivingHolders?: number;
    readonly allowZeroSurvivingHolders?: boolean;
    readonly at?:                       number | Date | string;
}

export interface VerifiedEpochRecovery {
    readonly recovery:                   EpochRecovery;
    readonly recoveryDigest:             string;
    readonly oldPolicyId:                string;
    readonly newPolicyId:                string;
    readonly proposedAnchor:             TrustAnchor;
    readonly newEpoch:                   Epoch;
    readonly recoveryGenesis:            Commit;
    readonly anchorWitnesses:            readonly string[];
    readonly signedBySurvivingHolderIds: readonly number[];
    readonly signedByWitnesses:          readonly string[];
    readonly signedByWitnessOrgs:        readonly string[];
    readonly contentPreserved:           boolean;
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

function stripOperatorAndMeta(networkJSON: JSONObject): JSONObject {
    let stripped = without(networkJSON, 'operator');
    stripped = without(stripped, 'eTags');
    stripped = without(stripped, 'revision');
    stripped = without(stripped, 'lastChange');
    return stripped;
}


/**
 * Canonical signing input for a surviving RNO holder signature on an `epochRecovery/v1` (SPECIFICATION.md 14.14).
 */
export function epochRecoverySurvivingHolderSigningBytes(unsignedContent: JSONObject,
                                                         algorithm:       string,
                                                         keyId:           string): Uint8Array {
    const clean = without(without(unsignedContent, 'survivingHolderSignatures'), 'witnessSignatures');
    return canonicalJSONBytes({
        ...clean,
        role: 'survivingHolder',
        algorithm,
        keyId,
    });
}

/**
 * Canonical signing input for a witness co-signature on an `epochRecovery/v1` (SPECIFICATION.md 14.14).
 */
export function epochRecoveryWitnessSigningBytes(unsignedContent: JSONObject,
                                                 witness:         string,
                                                 algorithm:       string,
                                                 keyId:           string,
                                                 signedAt:        number | Date | string): Uint8Array {
    const clean = without(without(unsignedContent, 'survivingHolderSignatures'), 'witnessSignatures');
    return canonicalJSONBytes({
        ...clean,
        role:     'witness',
        witness,
        signedAt: toTimestamp(timeOf(signedAt)),
        algorithm,
        keyId,
    });
}


/**
 * Witness-anchored emergency epoch recovery ceremony (`epochRecovery/v1`, SPECIFICATION.md 11.6 p. 2 and 14.14).
 */
export class EpochRecovery {

    private cachedDigest: string | undefined;

    private constructor(
        public readonly json:                      JSONObject,
        public readonly roamingNetworkId:          string,
        public readonly abandonedEpoch:            number,
        public readonly newEpoch:                  Epoch,
        public readonly anchorCheckpoint:          EpochRecoveryAnchorRef,
        public readonly newAnchor:                 TrustAnchor,
        public readonly recoveryGenesis:           Commit,
        public readonly newOperator:               JSONObject,
        public readonly reason:                    string,
        public readonly signedAt:                  number,
        public readonly validUntil:                number,
        public readonly survivingHolderSignatures: readonly SurvivingHolderSignature[],
        public readonly witnessSignatures:         readonly RecoveryWitnessSignature[]
    ) {}

    public get unsignedContent(): JSONObject {
        return without(without(this.json, 'survivingHolderSignatures'), 'witnessSignatures');
    }

    public get digest(): string {
        this.cachedDigest ??= toHex(hash('sha256', canonicalJSONBytes(this.unsignedContent)));
        return this.cachedDigest;
    }

    public static parse(value: JSONValue | undefined): EpochRecovery {

        const json = requireObject(value, 'An epoch recovery document');
        onlyProperties(json, [ '@context', 'roamingNetworkId', 'abandonedEpoch', 'newEpoch', 'anchorCheckpoint', 'newAnchor',
                               'recoveryGenesis', 'newOperator', 'reason', 'signedAt', 'validUntil',
                               'survivingHolderSignatures', 'witnessSignatures' ],
                       'An epoch recovery document');

        if (get(json, '@context') !== EPOCH_RECOVERY_CONTEXT)
            throw new POIError(`The JSON-LD context of an epoch recovery document must be '${EPOCH_RECOVERY_CONTEXT}'!`);

        const rnId = requireString(json, 'roamingNetworkId');
        if (!isValidPublicationId(rnId, 128))
            throw new POIError('Invalid roamingNetworkId in epoch recovery document!');

        const abandonedEpoch = requireInteger(json, 'abandonedEpoch', 1, 0xFFFFFFFF - 1, 'abandonedEpoch');
        const newEpoch       = parseEpoch(get(json, 'newEpoch'), 'Epoch recovery newEpoch');
        if (newEpoch.number !== abandonedEpoch + 1)
            throw new POIError('Epoch recovery newEpoch must equal abandonedEpoch + 1!');

        const acpObj = requireObject(get(json, 'anchorCheckpoint'), 'Epoch recovery anchorCheckpoint');
        onlyProperties(acpObj, [ 'checkpointId', 'sequence', 'commitId', 'revision', 'eTags' ], 'An anchorCheckpoint reference');
        const acpId  = requireString(acpObj, 'checkpointId');
        const aseq   = requireInteger(acpObj, 'sequence', 0, Number.MAX_SAFE_INTEGER, 'anchorCheckpoint sequence');
        const acmtId = requireString(acpObj, 'commitId');
        const arev   = requireInteger(acpObj, 'revision', 0, Number.MAX_SAFE_INTEGER, 'anchorCheckpoint revision');
        const aetags = parseETags(get(acpObj, 'eTags'), true, 'anchorCheckpoint eTags');
        if (!isHexId(acpId) || !isHexId(acmtId) || aetags.length === 0)
            throw new POIError('Invalid anchorCheckpoint fields in epoch recovery document!');

        const naObj = requireObject(get(json, 'newAnchor'), 'Epoch recovery newAnchor');
        if (get(naObj, '@context') !== undefined)
            throw new POIError("Epoch recovery newAnchor must be an embedded trust anchor without '@context'!");

        const newAnchor = TrustAnchor.fromJSON(naObj);
        if (newAnchor.id !== rnId)
            throw new POIError('Epoch recovery newAnchor must match roamingNetworkId!');

        for (const u of newAnchor.urls) {
            try {
                publicPublicationURL(u);
            }
            catch {
                throw new POIError('Epoch recovery newAnchor must declare public HTTPS URLs!');
            }
        }

        const canonicalNa = without(newAnchor.toJSON(), '@context');
        if (canonicalJSON(naObj) !== canonicalJSON(canonicalNa))
            throw new POIError('Epoch recovery newAnchor is not in canonical written form!');

        const genesis = Commit.parse(get(json, 'recoveryGenesis'));
        if (genesis.roamingNetworkId !== rnId          ||
            genesis.revision         !== 0             ||
            genesis.parentIds.length !== 0             ||
            genesis.changeSet        !== undefined     ||
            genesis.profiles         === undefined     ||
            !sameEpoch({ number: genesis.epoch, profiles: genesis.profiles }, newEpoch))
            throw new POIError('Epoch recovery recoveryGenesis must be a valid genesis commit of newEpoch!');

        const signedAt   = requireTimestamp(json, 'signedAt',   'signedAt');
        const validUntil = requireTimestamp(json, 'validUntil', 'validUntil');
        if (validUntil <= signedAt)
            throw new POIError('Invalid signedAt / validUntil window on epoch recovery document!');

        const newOpObj  = requireObject(get(json, 'newOperator'), 'Epoch recovery newOperator');
        const parsedOp  = RoamingNetworkOperator.parse(newOpObj, rnId);
        if (parsedOp.keyStatement === undefined)
            throw new POIError('Epoch recovery newOperator must carry a valid keyStatement!');

        TrustContext.create(newAnchor, parsedOp.keyStatement, {
            trustedIdentityKeyIds: newAnchor.keys,
            otherIdentityKeys:     parsedOp.identityKeys,
            at:                    signedAt,
        });

        const reason = requireString(json, 'reason');
        if (!isValidPublicationId(reason, 1024))
            throw new POIError('Epoch recovery reason must be a non-empty trimmed string!');

        const surviving: SurvivingHolderSignature[] = [];
        if (get(json, 'survivingHolderSignatures') !== undefined) {
            const shArr = requireArray(get(json, 'survivingHolderSignatures'), 'survivingHolderSignatures');
            if (shArr.length > 32)
                throw new POIError('Invalid survivingHolderSignatures array!');
            const seenSh = new Set<string>();
            for (const item of shArr) {
                const sObj = requireObject(item, 'A surviving holder signature');
                onlyProperties(sObj, [ 'algorithm', 'keyId', 'value' ], 'A surviving holder signature');
                const alg = requireString(sObj, 'algorithm');
                const kid = requireString(sObj, 'keyId');
                const val = requireString(sObj, 'value');
                if (alg.trim() === '' || !isLowerHex(kid) || kid.length !== 64 || val.trim() === '' || seenSh.has(kid))
                    throw new POIError('Invalid or duplicate surviving holder signature!');
                seenSh.add(kid);
                surviving.push({ algorithm: alg, keyId: kid, value: val });
            }
        }

        const wsArr = requireArray(get(json, 'witnessSignatures'), 'witnessSignatures');
        if (wsArr.length < 1 || wsArr.length > 32)
            throw new POIError('Epoch recovery witnessSignatures must hold 1 to 32 entries!');

        const witnesses: RecoveryWitnessSignature[] = [];
        const seenWs = new Set<string>();
        for (const item of wsArr) {
            const wObj = requireObject(item, 'A recovery witness signature');
            onlyProperties(wObj, [ 'witness', 'algorithm', 'keyId', 'signedAt', 'value' ], 'A recovery witness signature');
            const wit = requireString(wObj, 'witness');
            const alg = requireString(wObj, 'algorithm');
            const kid = requireString(wObj, 'keyId');
            const wAt = requireTimestamp(wObj, 'signedAt');
            const val = requireString(wObj, 'value');

            if (!isValidPublicationId(wit, 512) || alg.trim() === '' || !isLowerHex(kid) || kid.length !== 64 || val.trim() === '' || seenWs.has(kid))
                throw new POIError('Invalid or duplicate recovery witness signature!');
            seenWs.add(kid);
            witnesses.push({ witness: wit, algorithm: alg, keyId: kid, signedAt: wAt, value: val });
        }

        return new EpochRecovery(
            clone(json),
            rnId,
            abandonedEpoch,
            newEpoch,
            { checkpointId: acpId, sequence: aseq, commitId: acmtId, revision: arev, eTags: aetags },
            newAnchor,
            genesis,
            clone(newOpObj),
            reason,
            signedAt,
            validUntil,
            surviving,
            witnesses
        );

    }

}


/**
 * Verifies a witness-anchored `EpochRecovery` ceremony against the local pre-loss `TrustAnchor`, the full witnessed
 * `anchorCheckpoint`, and local `EpochRecoveryPolicy` (SPECIFICATION.md 14.14). Returns a review-before-trust proposal.
 */
export function verifyEpochRecovery(oldAnchor:        TrustAnchor,
                                    recoveryInput:    EpochRecovery | JSONValue,
                                    anchorCheckpoint: Checkpoint | JSONValue,
                                    policy:           EpochRecoveryPolicy,
                                    options: {
                                        readonly anchorVersion?:   RoamingNetwork | JSONValue;
                                        readonly recoveryVersion?: RoamingNetwork | JSONValue;
                                    } = {}): VerifiedEpochRecovery {

    const recovery = recoveryInput    instanceof EpochRecovery ? recoveryInput    : EpochRecovery.parse(recoveryInput);
    const anchorCp = anchorCheckpoint instanceof Checkpoint    ? anchorCheckpoint : Checkpoint.parse(anchorCheckpoint);

    if (oldAnchor.id !== recovery.roamingNetworkId)
        throw new POIError('Epoch recovery roamingNetworkId does not match the local pre-loss trust anchor!');

    const reqSurviving = policy.requiredSurvivingHolders ?? 1;
    const allowZero    = policy.allowZeroSurvivingHolders === true;
    if (reqSurviving < 0 || (reqSurviving === 0 && !allowZero))
        throw new POIError('Zero surviving holders require explicit allowZeroSurvivingHolders policy override!');

    const reqAnchorWit   = policy.requiredAnchorWitnesses   ?? 2;
    const reqRecoveryWit = policy.requiredRecoveryWitnesses ?? 2;
    if (reqAnchorWit < 1 || reqRecoveryWit < 1)
        throw new POIError('Epoch recovery requires at least 1 anchor witness and 1 recovery witness!');

    if (policy.at !== undefined) {
        const evalAt = timeOf(policy.at);
        if (evalAt < recovery.signedAt || evalAt > recovery.validUntil)
            throw new POIError('Epoch recovery ceremony is not valid at the evaluation timestamp!');
    }

    if (anchorCp.roamingNetworkId !== recovery.roamingNetworkId              ||
        anchorCp.epoch            !== recovery.abandonedEpoch                ||
        anchorCp.id               !== recovery.anchorCheckpoint.checkpointId ||
        anchorCp.sequence         !== recovery.anchorCheckpoint.sequence     ||
        anchorCp.commitId         !== recovery.anchorCheckpoint.commitId     ||
        anchorCp.revision         !== recovery.anchorCheckpoint.revision     ||
        !sameETags(anchorCp.eTags, recovery.anchorCheckpoint.eTags))
        throw new POIError('Supplied anchor checkpoint does not match epoch recovery anchorCheckpoint!');

    const anchorWitOrgs = new Set<string>();
    const anchorWitIds  = new Set<string>();
    const anchorWitKeys = new Set<string>();

    for (const sig of anchorCp.signatures) {
        if (sig.role !== SignatureRoles.Witness)
            continue;
        const tw = policy.witnesses.find(w => w.witness === sig.signer && w.key.id === sig.keyId);
        if (tw === undefined || !tw.key.isValidAt(sig.signedAt) || !tw.key.maySign(KeyUsages.Party) || anchorWitKeys.has(tw.key.id))
            continue;
        try {
            anchorCp.verifySignature(sig, tw.key);
            anchorWitKeys.add(tw.key.id);
            anchorWitIds.add(tw.witness);
            anchorWitOrgs.add(tw.organization ?? `id:${tw.witness}`);
        }
        catch {
            // Unverified extra witness signature ignored per S39
        }
    }

    if (anchorWitOrgs.size < reqAnchorWit)
        throw new POIError(`Anchor checkpoint carries ${String(anchorWitOrgs.size)} trusted witness organization(s), requiring ${String(reqAnchorWit)}!`);

    let contentPreserved = false;
    if ((options.anchorVersion !== undefined) !== (options.recoveryVersion !== undefined))
        throw new POIError('AnchorVersion and RecoveryVersion must either both be supplied or both omitted!');

    if (options.anchorVersion !== undefined && options.recoveryVersion !== undefined) {
        const parsedAnchorRn   = options.anchorVersion   instanceof RoamingNetwork ? options.anchorVersion   : RoamingNetwork.parse(options.anchorVersion);
        const parsedRecoveryRn = options.recoveryVersion instanceof RoamingNetwork ? options.recoveryVersion : RoamingNetwork.parse(options.recoveryVersion);

        if (!parsedAnchorRn.matchesCommitETags(anchorCp.eTags))
            throw new POIError('AnchorVersion does not match anchorCheckpoint ETags!');

        if (!parsedRecoveryRn.matchesCommitETags(recovery.recoveryGenesis.eTags))
            throw new POIError('RecoveryVersion does not match recoveryGenesis ETags!');

        if (parsedRecoveryRn.operator === undefined ||
            canonicalJSON(parsedRecoveryRn.operator.json) !== canonicalJSON(recovery.newOperator))
            throw new POIError('RecoveryVersion operator does not match epoch recovery newOperator!');

        const strippedAnchor   = stripOperatorAndMeta(parsedAnchorRn.content);
        const strippedRecovery = stripOperatorAndMeta(parsedRecoveryRn.content);
        if (canonicalJSON(strippedAnchor) !== canonicalJSON(strippedRecovery))
            throw new POIError('RecoveryVersion alters non-operator network infrastructure relative to AnchorVersion!');

        contentPreserved = true;
    }

    const oldHolderOfKey = new Map<string, number>();
    for (let hIdx = 0; hIdx < oldAnchor.holders.length; hIdx++) {
        const keys = oldAnchor.holders[hIdx];
        if (keys === undefined)
            continue;
        for (const kid of keys)
            oldHolderOfKey.set(kid, hIdx);
    }

    const oldKeysById           = new Map((policy.oldIdentityKeys ?? []).map(k => [ k.id, k ] as const));
    const unsigned              = recovery.unsignedContent;
    const signedSurvivingIdxSet = new Set<number>();

    for (const sig of recovery.survivingHolderSignatures) {
        const hIdx   = oldHolderOfKey.get(sig.keyId);
        const oldKey = oldKeysById.get(sig.keyId);
        if (hIdx === undefined || oldKey === undefined)
            continue;

        if (!oldKey.isValidAt(recovery.signedAt))
            throw new POIError(`Surviving holder identity key '${oldKey.id}' was not valid at signedAt!`);

        if (!recovery.newEpoch.profiles.allowsSignatureAlgorithm(sig.algorithm))
            throw new POIError(`Surviving holder signature algorithm '${sig.algorithm}' is not permitted by newEpoch!`);

        try {
            verifySignature(sig.algorithm, oldKey.key, epochRecoverySurvivingHolderSigningBytes(unsigned, sig.algorithm, sig.keyId), sig.value);
            signedSurvivingIdxSet.add(hIdx);
        }
        catch {
            throw new POIError('Invalid surviving holder signature on epoch recovery document!');
        }
    }

    if (signedSurvivingIdxSet.size < reqSurviving)
        throw new POIError(`Epoch recovery carries ${String(signedSurvivingIdxSet.size)} surviving holder signature(s), requiring ${String(reqSurviving)}!`);

    const recWitIds  = new Set<string>();
    const recWitOrgs = new Set<string>();

    for (const wsig of recovery.witnessSignatures) {

        // A signature outside [signedAt, validUntil] of the recovery counts for nothing, as in WWCP_POI3.
        if (wsig.signedAt < recovery.signedAt || wsig.signedAt > recovery.validUntil)
            continue;

        const tw = policy.witnesses.find(w => w.witness === wsig.witness && w.key.id === wsig.keyId);
        if (tw === undefined)
            continue;

        if (!tw.key.isValidAt(wsig.signedAt) || !tw.key.maySign(KeyUsages.Party))
            throw new POIError(`Recovery witness key '${tw.key.id}' is not valid or lacks 'party' usage!`);

        if (!recovery.newEpoch.profiles.allowsSignatureAlgorithm(wsig.algorithm))
            throw new POIError(`Recovery witness signature algorithm '${wsig.algorithm}' is not permitted by newEpoch!`);

        try {
            verifySignature(wsig.algorithm, tw.key.key, epochRecoveryWitnessSigningBytes(unsigned, wsig.witness, wsig.algorithm, wsig.keyId, wsig.signedAt), wsig.value);
            recWitIds.add(tw.witness);
            recWitOrgs.add(tw.organization ?? `id:${tw.witness}`);
        }
        catch {
            throw new POIError(`Invalid witness signature by '${wsig.witness}' on epoch recovery document!`);
        }
    }

    if (recWitOrgs.size < reqRecoveryWit)
        throw new POIError(`Epoch recovery carries ${String(recWitOrgs.size)} trusted witness organization(s), requiring ${String(reqRecoveryWit)}!`);

    return {
        recovery,
        recoveryDigest:             recovery.digest,
        oldPolicyId:                trustPolicyId(oldAnchor),
        newPolicyId:                trustPolicyId(recovery.newAnchor),
        proposedAnchor:             recovery.newAnchor,
        newEpoch:                   recovery.newEpoch,
        recoveryGenesis:            recovery.recoveryGenesis,
        anchorWitnesses:            [ ...anchorWitIds ].sort(ordinal),
        signedBySurvivingHolderIds: [ ...signedSurvivingIdxSet ].sort((a, b) => a - b),
        signedByWitnesses:          [ ...recWitIds ].sort(ordinal),
        signedByWitnessOrgs:        [ ...recWitOrgs ].sort(ordinal),
        contentPreserved,
    };

}
