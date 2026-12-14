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

import { onlyProperties, timeOf, timestampAt, toTimestamp } from '../common.ts';
import { canonicalJSON, canonicalJSONBytes, ordinal }     from '../json/canonical.ts';
import { clone, get, isArray, isObject, without, type JSONObject, type JSONValue } from '../json/value.ts';
import { isLowerHex, toHex }                              from '../encoding/text.ts';
import { hash }                                           from '../crypto/hash.ts';
import { verifySignature }                                from '../crypto/signature.ts';
import { parseETags, sameETags, type ETag }               from '../etags.ts';
import { KeyUsages, type POIPublicKey }                   from '../keys.ts';
import { Commit, SignatureRoles, type RoleSignature }     from '../history/commit.ts';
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
    /** The time the recovery is verified at, which its `signedAt` ... `validUntil` must enclose (14.14, invariant 1). */
    readonly at:                        number | Date | string;
    readonly oldIdentityKeys?:          readonly POIPublicKey[];
    readonly requiredAnchorWitnesses?:  number;
    readonly requiredRecoveryWitnesses?: number;
    readonly requiredSurvivingHolders?: number;
    readonly allowZeroSurvivingHolders?: boolean;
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

/** Whether the text identifies a key: 64 lower hex digits. */
function isKeyId(text: string | undefined): text is string {
    return text?.length === 64 && isLowerHex(text);
}

/** Section 14.14 permits rotation of credentials, not replacement of the operator identity. */
export function recoveryInvariant(network: JSONObject): JSONObject {
    const invariant = without(network, 'lastChange');
    const operator = network['operator'];
    if (isObject(operator))
        invariant['operator'] = without(operator, 'identityKeys', 'keyStatement', 'signingKeyCertificates', 'minConsensus', 'lastChange');
    return invariant;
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

    /**
     * Reads an epoch recovery as `EpochRecovery.TryParse` of WWCP_POI3 reads it, in its order and words: its properties,
     * context, roaming network, epochs, anchor checkpoint, new anchor, recovery genesis, new operator, reason, window and
     * signatures.
     */
    public static parse(value: JSONValue | undefined): EpochRecovery {

        if (!isObject(value))
            throw new POIError('An epoch recovery document must be a JSON object!');

        const json = value;

        onlyProperties(json, [ '@context', 'roamingNetworkId', 'abandonedEpoch', 'newEpoch', 'anchorCheckpoint', 'newAnchor',
                               'recoveryGenesis', 'newOperator', 'reason', 'signedAt', 'validUntil',
                               'survivingHolderSignatures', 'witnessSignatures' ],
                       'An epoch recovery document');

        if (get(json, '@context') !== EPOCH_RECOVERY_CONTEXT)
            throw new POIError(`The JSON-LD context of an epoch recovery document must be '${EPOCH_RECOVERY_CONTEXT}'!`);

        const rnId = textOf(json, 'roamingNetworkId');
        if (!isValidPublicationId(rnId, 128))
            throw new POIError('Invalid roamingNetworkId in epoch recovery document!');

        const abandonedEpoch = get(json, 'abandonedEpoch');
        if (!isInteger(abandonedEpoch, 1) || abandonedEpoch > 0xFFFFFFFF - 1)
            throw new POIError('Invalid abandonedEpoch in epoch recovery document!');

        const newEpoch = parseEpoch(get(json, 'newEpoch'), 'Epoch recovery newEpoch');
        if (newEpoch.number !== abandonedEpoch + 1)
            throw new POIError('Epoch recovery newEpoch must equal abandonedEpoch + 1!');

        const acpObj = get(json, 'anchorCheckpoint');
        if (!isObject(acpObj))
            throw new POIError('Invalid anchorCheckpoint in epoch recovery document!');

        onlyProperties(acpObj, [ 'checkpointId', 'sequence', 'commitId', 'revision', 'eTags' ], 'An anchorCheckpoint reference');

        const acpId     = textOf(acpObj, 'checkpointId');
        const acmtId    = textOf(acpObj, 'commitId');
        const aseq      = get(acpObj, 'sequence');
        const arev      = get(acpObj, 'revision');
        const aetagsArr = get(acpObj, 'eTags');
        if (acpId === undefined || !isHexId(acpId) || acmtId === undefined || !isHexId(acmtId) ||
            !isInteger(aseq, 0) || !isInteger(arev, 0) || !isArray(aetagsArr) || aetagsArr.length === 0)
            throw new POIError('Invalid anchorCheckpoint fields in epoch recovery document!');

        const aetags = parseETags(aetagsArr, true, 'anchorCheckpoint eTags');

        const naObj = get(json, 'newAnchor');
        if (!isObject(naObj) || get(naObj, '@context') !== undefined)
            throw new POIError("Epoch recovery newAnchor must be an embedded trust anchor without '@context'!");

        const newAnchor = TrustAnchor.fromJSON(naObj);
        if (newAnchor.id !== rnId || !newAnchor.urls.every(url => verifies(() => { publicPublicationURL(url); })))
            throw new POIError('Epoch recovery newAnchor must match roamingNetworkId and declare public HTTPS URLs!');

        const canonicalNa = without(newAnchor.toJSON(), '@context');
        if (canonicalJSON(naObj) !== canonicalJSON(canonicalNa))
            throw new POIError('Epoch recovery newAnchor is not in canonical written form!');

        const genObj = get(json, 'recoveryGenesis');
        if (!isObject(genObj))
            throw new POIError('Invalid recoveryGenesis in epoch recovery document!');

        const genesis = Commit.parse(genObj);
        if (genesis.roamingNetworkId !== rnId          ||
            genesis.revision         !== 0             ||
            genesis.parentIds.length !== 0             ||
            genesis.changeSet        !== undefined     ||
            genesis.profiles         === undefined     ||
            !sameEpoch({ number: genesis.epoch, profiles: genesis.profiles }, newEpoch))
            throw new POIError('Epoch recovery recoveryGenesis must be a valid genesis commit of newEpoch!');

        const newOpObj = get(json, 'newOperator');
        if (!isObject(newOpObj))
            throw new POIError('Invalid newOperator in epoch recovery document!');

        const parsedOp = RoamingNetworkOperator.parse(newOpObj, rnId);
        if (parsedOp.keyStatement === undefined)
            throw new POIError('Epoch recovery newOperator keyStatement does not satisfy newAnchor quorum!');

        // At the signedAt of the recovery, or now where it names none as POI writes it, as WWCP_POI3 asks; the window
        // of the document is checked after its reason, in the order of WWCP_POI3 (EpochRecovery.TryParse).
        TrustContext.create(newAnchor, parsedOp.keyStatement, {
            trustedIdentityKeyIds: newAnchor.keys,
            otherIdentityKeys:     parsedOp.identityKeys,
            at:                    timestampAt(json, 'signedAt') ?? Date.now(),
        });

        // newOperator is the operator of the recovery genesis, so as with every version a commit of newEpoch carries, its
        // keyStatement and the certificates of its signing keys are signed in algorithms newEpoch accepts (14.14, invariant 1).
        for (const signature of parsedOp.keyStatement.signatures)
            if (!newEpoch.profiles.allowsSignatureAlgorithm(signature.algorithm))
                throw new POIError(`Epoch recovery newOperator keyStatement signature algorithm '${signature.algorithm}' is not permitted by newEpoch!`);

        for (const certificate of parsedOp.signingKeyCertificates)
            if (!newEpoch.profiles.allowsSignatureAlgorithm(certificate.algorithm))
                throw new POIError(`Epoch recovery newOperator certificate of the signing key '${certificate.signingKey.id}' algorithm '${certificate.algorithm}' is not permitted by newEpoch!`);

        const reason = textOf(json, 'reason');
        if (!isValidPublicationId(reason, 1024))
            throw new POIError('Epoch recovery reason must be a non-empty trimmed string!');

        const signedAt   = timestampAt(json, 'signedAt');
        const validUntil = timestampAt(json, 'validUntil');
        if (signedAt === undefined || validUntil === undefined || validUntil <= signedAt)
            throw new POIError('Invalid signedAt / validUntil window on epoch recovery document!');

        const surviving: SurvivingHolderSignature[] = [];
        const shArr = get(json, 'survivingHolderSignatures');
        if (shArr !== undefined) {

            if (!isArray(shArr) || shArr.length > 32)
                throw new POIError('Invalid survivingHolderSignatures array!');

            const seenSh = new Set<string>();
            for (const sObj of shArr) {

                if (!isObject(sObj))
                    throw new POIError('Invalid surviving holder signature!');

                onlyProperties(sObj, [ 'algorithm', 'keyId', 'value' ], 'A surviving holder signature');

                const alg = textOf(sObj, 'algorithm');
                const kid = textOf(sObj, 'keyId');
                const val = textOf(sObj, 'value');
                if (isBlank(alg) || !isKeyId(kid) || isBlank(val) || seenSh.has(kid))
                    throw new POIError('Invalid or duplicate surviving holder signature!');

                seenSh.add(kid);
                surviving.push({ algorithm: alg, keyId: kid, value: val });

            }

        }

        const wsArr = get(json, 'witnessSignatures');
        if (!isArray(wsArr) || wsArr.length < 1 || wsArr.length > 32)
            throw new POIError('Epoch recovery witnessSignatures must hold 1 to 32 entries!');

        const witnesses: RecoveryWitnessSignature[] = [];
        const seenWs = new Set<string>();
        for (const wObj of wsArr) {

            if (!isObject(wObj))
                throw new POIError('Invalid recovery witness signature!');

            onlyProperties(wObj, [ 'witness', 'algorithm', 'keyId', 'signedAt', 'value' ], 'A recovery witness signature');

            const wit = textOf(wObj, 'witness');
            const alg = textOf(wObj, 'algorithm');
            const kid = textOf(wObj, 'keyId');
            const val = textOf(wObj, 'value');
            const wAt = timestampAt(wObj, 'signedAt');

            if (!isValidPublicationId(wit, 512) || isBlank(alg) || !isKeyId(kid) || isBlank(val) || wAt === undefined || seenWs.has(kid))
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


/** Whether the given check passes, rather than throws. */
function verifies(check: () => void): boolean {
    try {
        check();
        return true;
    }
    catch {
        return false;
    }
}

/**
 * The holders of the given trust anchor whose `roamingNetworkOperator` signatures among the given ones count, as
 * `OperatorHoldersSigning` of WWCP_POI3 finds them: by a signing key the given operator certifies for an identity key the
 * anchor names, valid at its `signedAt`, for signing as a party, verifying, each holder once. Strict where the algorithms
 * allowed are given: then every `roamingNetworkOperator` signature must count, and the first one that does not refuses
 * the recovery, in the words of WWCP_POI3.
 */
function operatorHoldersSigning(operator:   RoamingNetworkOperator | undefined,
                                anchor:     TrustAnchor,
                                signatures: readonly RoleSignature[],
                                verified:   (signature: RoleSignature, key: POIPublicKey) => boolean,
                                allowed?:   (algorithm: string) => boolean): Set<number> {

    const holderOfKey = new Map<string, number>();
    anchor.holders.forEach((keyIds, index) => { for (const keyId of keyIds) holderOfKey.set(keyId, index); });

    const trustedKeyIds = new Set(anchor.keys);
    const holders       = new Set<number>();

    for (const signature of signatures) {

        if (signature.role !== SignatureRoles.RoamingNetworkOperator)
            continue;

        let why: string | undefined;

        const certificate = operator?.signingKeyCertificates.find(candidate => candidate.signingKey.id === signature.keyId);

        if (operator === undefined || certificate === undefined)
            why = `its key '${signature.keyId}' is not certified by the operator`;

        else {

            let identityKey:      POIPublicKey | undefined;
            let certificateError: string = '';

            try {
                identityKey = certificate.verify(operator.identityKeys, trustedKeyIds);
            }
            catch (e) {
                certificateError = e instanceof Error ? e.message : String(e);
            }

            const holder = identityKey === undefined ? undefined : holderOfKey.get(identityKey.id);

            if (identityKey === undefined)
                why = certificateError;

            else if (holder === undefined)
                why = `the identity key '${identityKey.id}' is not one of the trust anchor`;

            else if (!certificate.signingKey.maySign(KeyUsages.Party) || !certificate.signingKey.isValidAt(signature.signedAt))
                why = `its key '${signature.keyId}' is not valid at its signedAt or not for signing as a party`;

            else if (allowed !== undefined && !allowed(signature.algorithm))
                why = `its algorithm '${signature.algorithm}' is not permitted by newEpoch`;

            else if (!verified(signature, certificate.signingKey))
                why = 'it does not verify';

            else
                holders.add(holder);

        }

        if (why !== undefined && allowed !== undefined)
            throw new POIError(`Invalid roamingNetworkOperator signature of the recovery genesis by '${signature.keyId}': ${why}!`);

    }

    return holders;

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

    const { requiredSurvivingHolders: reqSurviving = 1, requiredAnchorWitnesses: reqAnchorWit = 2,
            requiredRecoveryWitnesses: reqRecoveryWit = 2 } = policy;
    if (![reqSurviving, reqAnchorWit, reqRecoveryWit].every(Number.isSafeInteger))
        throw new POIError('Recovery quorum thresholds must be integers', { code: 'INVALID_POLICY' });
    const allowZero    = policy.allowZeroSurvivingHolders === true;
    if (reqSurviving < 0 || (reqSurviving === 0 && !allowZero))
        throw new POIError('Zero surviving holders require explicit AllowZeroSurvivingHolders policy override!');

    if (reqAnchorWit < 1 || reqRecoveryWit < 1)
        throw new POIError('Epoch recovery requires at least 1 anchor witness and 1 recovery witness!');

    if (typeof policy.at !== 'number' && typeof policy.at !== 'string' && !(policy.at instanceof Date))
        throw new POIError('An explicit recovery evaluation time is required', { code: 'INVALID_TIME' });
    const evalAt = timeOf(policy.at);
    if (!(recovery.signedAt <= evalAt && evalAt <= recovery.validUntil))
        throw new POIError('Epoch recovery ceremony is not valid at the evaluation timestamp!');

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

    // The pre-loss version of the anchor checkpoint and the version of the recovery genesis, both required: the recovery
    // changes the operator only (14.14, point 3).
    if (options.anchorVersion === undefined || options.recoveryVersion === undefined)
        throw new POIError('Epoch recovery requires both anchorVersion and recoveryVersion!');

    const anchorVersion   = options.anchorVersion   instanceof RoamingNetwork ? options.anchorVersion   : RoamingNetwork.parse(options.anchorVersion);
    const recoveryVersion = options.recoveryVersion instanceof RoamingNetwork ? options.recoveryVersion : RoamingNetwork.parse(options.recoveryVersion);

    if (!anchorVersion.matchesCommitETags(anchorCp.eTags))
        throw new POIError('anchorVersion does not match anchorCheckpoint ETags!');

    if (!recoveryVersion.matchesCommitETags(recovery.recoveryGenesis.eTags))
        throw new POIError('recoveryVersion does not match recoveryGenesis ETags!');

    if (recoveryVersion.operator === undefined ||
        canonicalJSON(recoveryVersion.operator.json) !== canonicalJSON(recovery.newOperator))
        throw new POIError('RecoveryVersion operator does not match epoch recovery newOperator!');

    const strippedAnchor   = recoveryInvariant(anchorVersion.content);
    const strippedRecovery = recoveryInvariant(recoveryVersion.content);
    if (canonicalJSON(strippedAnchor) !== canonicalJSON(strippedRecovery))
        throw new POIError('RecoveryVersion alters non-operator network infrastructure relative to AnchorVersion!');

    // The anchor checkpoint carries the quorum of the operator of the pre-loss trust anchor: the operator carried it
    // before the loss, independent witnesses confirmed it (14.14, invariant 2). Witnesses alone make no anchor.
    const anchorHolders = operatorHoldersSigning(anchorVersion.operator, oldAnchor, anchorCp.signatures,
                                                 (signature, key) => verifies(() => { anchorCp.verifySignature(signature, key); }));

    if (anchorHolders.size < oldAnchor.minConsensus)
        throw new POIError(`Anchor checkpoint carries roamingNetworkOperator signatures of ${String(anchorHolders.size)} holder(s) of the pre-loss trust anchor, requiring ${String(oldAnchor.minConsensus)}!`);

    // The recovery genesis carries the quorum of newAnchor: its holders confirm the content the new epoch starts with, not
    // only their keys; every roamingNetworkOperator signature of it counts, in an algorithm newEpoch accepts (invariant 3).
    const genesisHolders = operatorHoldersSigning(recoveryVersion.operator, recovery.newAnchor, recovery.recoveryGenesis.signatures,
                                                  (signature, key) => verifies(() => { recovery.recoveryGenesis.verifySignature(signature, key); }),
                                                  algorithm => recovery.newEpoch.profiles.allowsSignatureAlgorithm(algorithm));

    if (genesisHolders.size < recovery.newAnchor.minConsensus)
        throw new POIError(`Recovery genesis carries roamingNetworkOperator signatures of ${String(genesisHolders.size)} holder(s) of newAnchor, requiring ${String(recovery.newAnchor.minConsensus)}!`);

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
            throw new POIError('Invalid surviving holder signature on epoch recovery!');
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
            throw new POIError(`Recovery witness key '${tw.key.id}' is not valid or authorized for 'party'!`);

        if (!recovery.newEpoch.profiles.allowsSignatureAlgorithm(wsig.algorithm))
            throw new POIError(`Recovery witness signature algorithm '${wsig.algorithm}' is not permitted by newEpoch!`);

        try {
            verifySignature(wsig.algorithm, tw.key.key, epochRecoveryWitnessSigningBytes(unsigned, wsig.witness, wsig.algorithm, wsig.keyId, wsig.signedAt), wsig.value);
            recWitIds.add(tw.witness);
            recWitOrgs.add(tw.organization ?? `id:${tw.witness}`);
        }
        catch {
            throw new POIError('Invalid witness signature on epoch recovery!');
        }
    }

    if (recWitOrgs.size < reqRecoveryWit)
        throw new POIError(`Epoch recovery is signed by ${String(recWitOrgs.size)} trusted witness organization(s), requiring ${String(reqRecoveryWit)}!`);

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
    };

}
