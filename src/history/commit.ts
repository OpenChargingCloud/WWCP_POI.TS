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

import { limitedList } from '../verificationBudget.ts';
import {
    checkContext,
    onlyProperties,
    optionalString,
    requireArray,
    requireInteger,
    requireObject,
    requireString,
    requireTimestamp,
    toTimestamp,
    CONTEXT_PREFIX,
} from '../common.ts';
import { canonicalJSONBytes } from '../json/canonical.ts';
import { get, isArray, isObject, without, type JSONObject, type JSONValue } from '../json/value.ts';
import { toHex, isLowerHex } from '../encoding/text.ts';
import { hash, hashAlgorithmOfIdentification, type HashAlgorithm } from '../crypto/hash.ts';
import { verifySignature } from '../crypto/signature.ts';
import { etagToJSON, parseETags, type ETag } from '../etags.ts';
import { EpochProfiles, type Epoch } from './epoch.ts';
import { ChangeSet, changeSetAsWritten, MERGE_CHANGE_SET_ID_PREFIX } from './changeSet.ts';
import { trimmed } from '../network/versionTexts.ts';
import type { POIPublicKey } from '../keys.ts';
import type { RoamingNetwork } from '../network/roamingNetwork.ts';
import { POIError } from '../errors.ts';

export const COMMIT_CONTEXT = CONTEXT_PREFIX + 'roamingNetwork/commit/v3';
export const COMMIT_SIGNATURE_CONTEXT = CONTEXT_PREFIX + 'roamingNetwork/commitSignature/v1';

/** The context of the signature input of a commit signature naming the signatures of the change set it covers (5.4). */
export const COMMIT_SIGNATURE_V2_CONTEXT = CONTEXT_PREFIX + 'roamingNetwork/commitSignature/v2';

/** The roles of commit and checkpoint signatures (5.4, 10.2). */
export const SignatureRoles = {
    Leader: 'leader',
    RoamingNetworkOperator: 'roamingNetworkOperator',
    ChargingStationOperator: 'chargingStationOperator',
    Witness: 'witness',
} as const;

/** A signature of a commit or a checkpoint (5.4, 10.2), as WWCP_POI3 reads it: its role, time, algorithm, key and value trimmed. */
export interface RoleSignature {
    readonly role: string;
    readonly signer: string | undefined;
    readonly signedAt: number;
    readonly algorithm: string;
    readonly keyId: string;
    readonly value: string;
    /**
     * The keys of the signatures of the change set a commit signature covers, in the order it covers them
     * (`commitSignature/v2`, 5.4); none for one covering every one in the order the commit holds them (`commitSignature/v1`),
     * and for every signature of a checkpoint.
     */
    readonly changeSetSignatures?: readonly string[];
    readonly json: JSONObject;
}

/**
 * Reads a signature of a commit or a checkpoint (5.4, 10.2), as WWCP_POI3 does (`RoamingNetworkCommitSignature.TryParse`).
 * One of a commit may name the signatures of the change set it covers (`changeSetSignatures`), one of a checkpoint not.
 */
export function parseRoleSignature(value: JSONValue | undefined, what: string, ofACheckpoint = false): RoleSignature {
    const json = requireObject(value, what);

    onlyProperties(
        json,
        ['role', 'signer', 'signedAt', 'algorithm', 'keyId', 'value', ...(ofACheckpoint ? [] : ['changeSetSignatures'])],
        what,
    );

    // The signatures of the change set it covers, by their keys, in their order: no key empty, none twice.
    const of = what.charAt(0).toLowerCase() + what.slice(1);
    const changeSetSignatures = get(json, 'changeSetSignatures');

    if (changeSetSignatures !== undefined) {
        if (!isArray(changeSetSignatures) || changeSetSignatures.some(keyId => typeof keyId !== 'string'))
            throw new POIError(`The changeSetSignatures of ${of} must be a JSON array of texts!`);

        const seen = new Set<string>();

        for (const keyId of changeSetSignatures as string[]) {
            if (trimmed(keyId) === '') throw new POIError(`The changeSetSignatures of ${of} must not name an empty key!`);

            if (seen.has(keyId)) throw new POIError(`The changeSetSignatures of ${of} must not name the key '${keyId}' twice!`);

            seen.add(keyId);
        }
    }

    // Its texts as WWCP_POI3 reads them (RoamingNetworkCommitSignature.TryParse): the role, the time, the algorithm, the
    // key and the value trimmed (ParseMandatoryText), the signer as given; none of them empty, nor whitespace alone, so
    // that a role, a signer, a key or a value of nothing is refused when read, before anything counts it. What a signature
    // signs is its fields as read.
    const text = (property: string, label: string): string =>
        trimmed(requireString(json, property, `The ${label} of ${what.toLowerCase()}`));
    const role = text('role', 'role');
    const signer = optionalString(json, 'signer', `The signer of ${what.toLowerCase()}`);
    const signedAt = requireTimestamp(
        { signedAt: text('signedAt', 'signedAt') },
        'signedAt',
        `The signedAt of ${what.toLowerCase()}`,
    );
    const algorithm = text('algorithm', 'algorithm');
    const keyId = text('keyId', 'keyId');
    const signature = text('value', 'value');

    for (const [property, given] of [
        ['role', role],
        ['signer', signer],
        ['algorithm', algorithm],
        ['keyId', keyId],
        ['value', signature],
    ] as const)
        if (given !== undefined && trimmed(given) === '')
            throw new POIError(`The ${property} of ${what.toLowerCase()} must not be empty!`);

    return {
        role,
        signer,
        signedAt,
        algorithm,
        keyId,
        value: signature,
        ...(changeSetSignatures === undefined ? {} : { changeSetSignatures: [...(changeSetSignatures as string[])] }),
        json,
    };
}

const sameChangeSetSignatures = (a: readonly string[] | undefined, b: readonly string[] | undefined): boolean =>
    a === undefined ? b === undefined : b?.length === a.length && a.every((item, index) => item === b[index]);

/** Whether two signatures of a commit or checkpoint are the same: of one role, signer, time, algorithm, key, value and covered change-set signatures. */
export const sameRoleSignature = (a: RoleSignature, b: RoleSignature): boolean =>
    a.role === b.role &&
    a.signer === b.signer &&
    a.signedAt === b.signedAt &&
    a.algorithm === b.algorithm &&
    a.keyId === b.keyId &&
    a.value === b.value &&
    sameChangeSetSignatures(a.changeSetSignatures, b.changeSetSignatures);

/**
 * Whether two signatures of a commit or checkpoint are of one key in one role (`IsOfTheSameKeyAndRoleAs` of WWCP_POI):
 * where a checkpoint is taken, the first of them that verifies is kept (S39).
 */
export const ofTheSameKeyAndRole = (a: RoleSignature, b: RoleSignature): boolean => a.keyId === b.keyId && a.role === b.role;

/**
 * A signature of a commit or checkpoint as WWCP_POI names it in its messages (`ToString`): its role, its signer if it
 * names one, its key and when it signed.
 */
export const describeRoleSignature = (signature: RoleSignature): string =>
    `${signature.role}${signature.signer === undefined ? '' : ` ${signature.signer}`} with '${signature.keyId}' at ${toTimestamp(signature.signedAt)}`;

/** The signature input of a commit or checkpoint signature: its own fields, and what it signs under `property`. */
export function roleSignatureBytes(context: string, signature: RoleSignature, property: string, signed: JSONObject): Uint8Array {
    const json: JSONObject = {
        '@context': context,
        algorithm: signature.algorithm,
        keyId: signature.keyId,
        role: signature.role,
        signedAt: toTimestamp(signature.signedAt),
    };

    if (signature.signer !== undefined) json['signer'] = signature.signer;

    if (signature.changeSetSignatures !== undefined) json['changeSetSignatures'] = [...signature.changeSetSignatures];

    json[property] = signed;

    return canonicalJSONBytes(json);
}

/**
 * A commit: one step of the history of a roaming network (SPECIFICATION.md section 5). Read only when its `@id` is the
 * digest, with the identification hash of its epoch, of its content: `@context`, `roamingNetworkId`, `revision`, `eTags`,
 * `epoch` (from the second epoch on), `profiles` (the genesis of an epoch), `parentIds` and its change set without the
 * signatures of either.
 */
export class Commit {
    private constructor(
        public readonly id: string,
        public readonly roamingNetworkId: string,
        public readonly revision: number,
        public readonly eTags: readonly ETag[],
        public readonly epoch: number,
        public readonly parentIds: readonly string[],
        public readonly changeSet: JSONObject | undefined,
        public readonly signatures: readonly RoleSignature[],
        public readonly identificationHash: HashAlgorithm,
        /** The profiles of the epoch this commit starts, for the genesis of an epoch after the first one (11.3). */
        public readonly profiles: EpochProfiles | undefined,
        public readonly json: JSONObject,
    ) {}

    /**
     * The genesis of an epoch after the first one (11.3): the version of the final checkpoint of the epoch before, nothing
     * applied, revision 0, naming the epoch and its profiles, identified with its identification hash. Every server
     * starting the epoch from the same final checkpoint makes the same; signatures do not change its identification.
     */
    public static genesisOf(roamingNetworkId: string, eTags: JSONValue, epoch: Epoch): Commit {
        const content: JSONObject = {
            '@context': COMMIT_CONTEXT,
            roamingNetworkId,
            revision: 0,
            eTags,
            epoch: epoch.number,
            profiles: epoch.profiles.toJSON(),
        };

        return Commit.parse({ '@id': toHex(hash(epoch.profiles.identificationHash, canonicalJSONBytes(content))), ...content });
    }

    /**
     * Builds the deterministic unsigned merge commit of `left` and `right` (5.3), with `left` and `right` in canonical
     * commit order, `revision = max(left.revision, right.revision) + 1`, and the merge change set embedded without
     * `@context` or `signatures`.
     */
    public static merge(left: Commit, right: Commit, changeSet: ChangeSet, network: RoamingNetwork): Commit {
        const revision = Math.max(left.revision, right.revision) + 1;
        const content: JSONObject = {
            '@context': COMMIT_CONTEXT,
            roamingNetworkId: network.id,
            revision,
            eTags: network.eTags().map(eTag => etagToJSON(eTag, 'hex')),
            ...(left.epoch > 1 ? { epoch: left.epoch } : {}),
            parentIds: [left.id, right.id],
            changeSet: without(changeSetAsWritten(changeSet.json), '@context', 'signatures'),
        };

        return Commit.parse({ '@id': toHex(hash(left.identificationHash, canonicalJSONBytes(content))), ...content });
    }

    public static parse(value: JSONValue | undefined): Commit {
        const json = requireObject(value, 'A commit');

        checkContext(json, COMMIT_CONTEXT, 'a commit');
        onlyProperties(
            json,
            [
                '@id',
                '@context',
                'roamingNetworkId',
                'revision',
                'eTags',
                'epoch',
                'profiles',
                'parentIds',
                'changeSet',
                'signatures',
            ],
            'A commit',
        );

        const id = requireString(json, '@id', 'The identification of a commit');

        if (!isLowerHex(id) || ![64, 96, 128].includes(id.length))
            throw new POIError('Missing or invalid commit identification!');

        const roamingNetworkId = requireString(json, 'roamingNetworkId', `The roaming network of the commit '${id}'`);
        const revision = requireInteger(json, 'revision', 0, Number.MAX_SAFE_INTEGER, `The revision of the commit '${id}'`);
        const eTags = parseETags(get(json, 'eTags'), true, `The ETags of the commit '${id}'`);
        const epoch =
            get(json, 'epoch') === undefined
                ? 1
                : requireInteger(json, 'epoch', 2, Number.MAX_SAFE_INTEGER, `The epoch of the commit '${id}'`);

        const parentIdsJSON = get(json, 'parentIds');
        const parentIds =
            parentIdsJSON === undefined
                ? []
                : requireArray(parentIdsJSON, 'The parent commit identifications').map(parentId => {
                      if (!isLowerHex(parentId) || ![64, 96, 128].includes(parentId.length))
                          throw new POIError('Invalid parent commit identification!');
                      return parentId;
                  });

        if (parentIdsJSON !== undefined && (parentIds.length === 0 || parentIds.length > 2))
            throw new POIError('A commit has one parent, or two for a merge!');

        if (parentIds.length === 2 && parentIds[0] === parentIds[1]) throw new POIError('A commit must not name a parent twice.');

        const changeSet = get(json, 'changeSet');

        if (changeSet !== undefined && !isObject(changeSet)) throw new POIError('The change set must be a JSON object!');

        // Its change set read before its identification is checked, as RoamingNetworkCommit.TryParse reads it: one it can
        // not read is refused in its own words, not as a commit identified over another content.
        let parsedChangeSet: ChangeSet | undefined;

        if (changeSet !== undefined) {
            try {
                parsedChangeSet = ChangeSet.parse(changeSet);
            } catch (e) {
                throw new POIError(`Invalid change set: ${e instanceof Error ? e.message : String(e)}`);
            }
        }

        if ((parentIds.length === 0) !== (changeSet === undefined))
            throw new POIError(`The commit '${id}' must have parents and a change set, or neither, as a genesis commit!`);

        // The ETags of its version (8.3), as WWCP_POI3 requires them: its json, its cbor and its effectiveTree ETags.
        for (const format of ['json', 'cbor', 'effectiveTree'] as const)
            if (!eTags.some(eTag => eTag.format === format))
                throw new POIError(
                    `The commit '${id}' names no ${format} ETag: a commit requires the json, cbor and effectiveTree ETags of its version!`,
                );

        const signaturesJSON = get(json, 'signatures');
        const signatures =
            signaturesJSON === undefined
                ? []
                : limitedList('maxSignatures', requireArray(signaturesJSON, 'The signatures of a commit')).map(signature =>
                      parseRoleSignature(signature, 'A signature of a commit'),
                  );

        if (parentIds.length !== 1)
            for (const signature of signatures)
                if (signature.changeSetSignatures !== undefined)
                    throw new POIError(
                        parentIds.length === 0
                            ? "A signature of a genesis commit must not name the property 'changeSetSignatures'!"
                            : "A signature of a merge commit must not name the property 'changeSetSignatures'!",
                    );

        // The identification hash of the epoch: SHA-256 in the first one, told by the length of the identification; the
        // genesis of a later epoch names its profiles (11.3), no other commit does.
        const identificationHash = hashAlgorithmOfIdentification(id);
        let profiles: EpochProfiles | undefined;

        try {
            profiles = get(json, 'profiles') === undefined ? undefined : EpochProfiles.parse(get(json, 'profiles'));
        } catch (e) {
            throw new POIError(`Invalid profiles of the epoch: ${e instanceof Error ? e.message : String(e)}`);
        }

        if ((profiles !== undefined) !== (parentIds.length === 0 && epoch > 1))
            throw new POIError(
                `The genesis of an epoch after the first one names the profiles of the epoch, no other commit does: '${id}'!`,
            );

        if (
            profiles !== undefined
                ? profiles.identificationHash !== identificationHash
                : epoch === 1 && identificationHash !== 'sha256'
        )
            throw new POIError(`The commit '${id}' is not identified with the identification hash of its epoch!`);

        if (parentIds.some(parentId => hashAlgorithmOfIdentification(parentId) !== identificationHash))
            throw new POIError(
                `The commit '${id}' and its parents are not identified with the same hash, the one of their epoch!`,
            );

        const commit = new Commit(
            id,
            roamingNetworkId,
            revision,
            eTags,
            epoch,
            parentIds,
            changeSet,
            signatures,
            identificationHash,
            profiles,
            json,
        );
        const computed = toHex(hash(identificationHash, canonicalJSONBytes(commit.identificationContent())));

        if (computed !== id)
            throw new POIError(`The commit identification '${id}' is not the one of its content, '${computed}'!`);

        // Its change set identified by its content, with changes, unless it is the one of a merge, identified by its parents (4, 5.2).
        if (parsedChangeSet !== undefined) {
            if (parentIds.length === 1 && parsedChangeSet.id.startsWith(MERGE_CHANGE_SET_ID_PREFIX))
                throw new POIError(
                    `The change set '${parsedChangeSet.id}' of the commit '${id}' is identified as the change set of a merge, which only a merge commit has!`,
                );

            if (parentIds.length === 1 && parsedChangeSet.changes.length === 0)
                throw new POIError(
                    `The change set '${parsedChangeSet.id}' of the commit '${id}' has no changes: it would change nothing!`,
                );
        }

        if (revision === 0 && parentIds.length > 0) throw new POIError(`The commit '${id}' of revision 0 has parents!`);

        if (revision !== 0 && parentIds.length === 0) throw new POIError('A genesis commit must have revision 0!');

        return commit;
    }

    /**
     * What the identification is the digest of: the commit without `@id`, its signatures and those of its change set; its
     * change set as WWCP_POI3 writes it again, as it identifies a commit over it (RoamingNetworkCommit.TryParse).
     */
    public identificationContent(): JSONObject {
        const content = without(this.json, '@id', 'signatures', 'changeSet');
        content['@context'] = COMMIT_CONTEXT;

        // The profiles of the epoch it starts as WWCP_POI3 writes them again: an absent list of signature algorithms as [].
        if (this.profiles !== undefined) content['profiles'] = this.profiles.toJSON();

        if (this.changeSet !== undefined)
            content['changeSet'] = without(changeSetAsWritten(this.changeSet), 'signatures', '@context');

        return content;
    }

    /**
     * The commit as a signature of it signs it: with its `@context`, its `@id` and the signatures of its change set (5.4);
     * its change set as WWCP_POI3 writes it again.
     */
    public signedContent(signature?: RoleSignature): JSONObject {
        const content = without(this.json, 'signatures', 'changeSet');
        content['@context'] = COMMIT_CONTEXT;

        if (this.profiles !== undefined) content['profiles'] = this.profiles.toJSON();

        if (this.changeSet !== undefined) {
            const changeSet = without(changeSetAsWritten(this.changeSet), '@context');

            // A signature naming the signatures of the change set it covers signs exactly those, in its order (5.4).
            if (signature?.changeSetSignatures !== undefined) changeSet['signatures'] = this.namedChangeSetSignatures(signature);

            content['changeSet'] = changeSet;
        }

        return content;
    }

    /** The signature input of one of its signatures (5.4): under `commitSignature/v2` where it names the signatures of the change set it covers. */
    public signingBytes(signature: RoleSignature): Uint8Array {
        return roleSignatureBytes(
            signature.changeSetSignatures === undefined ? COMMIT_SIGNATURE_CONTEXT : COMMIT_SIGNATURE_V2_CONTEXT,
            signature,
            'commit',
            this.signedContent(signature),
        );
    }

    /**
     * Whether a signature of this commit names the signatures of the change set it covers (`NamesChangeSetSignatures`):
     * the commit of a change set, which is signed; neither a genesis, which has none, nor a merge, whose change set is not.
     */
    public get namesChangeSetSignatures(): boolean {
        return this.changeSet !== undefined && this.parentIds.length === 1;
    }

    /**
     * The signatures of the change set the given signature of this commit covers, as the change set writes them, in the order
     * it covers them (`NamedChangeSetSignatures`): those it names, every one in the order this commit holds them otherwise.
     * Refused where it names one this commit does not hold, which can not be checked here.
     */
    public namedChangeSetSignatures(signature: RoleSignature): JSONObject[] {
        if (signature.changeSetSignatures !== undefined && !this.namesChangeSetSignatures)
            throw new POIError(
                this.parentIds.length === 0
                    ? "A signature of a genesis commit must not name the property 'changeSetSignatures'!"
                    : "A signature of a merge commit must not name the property 'changeSetSignatures'!",
            );

        const signatures = this.changeSet === undefined ? undefined : get(changeSetAsWritten(this.changeSet), 'signatures');
        const held = isArray(signatures) ? signatures.filter(isObject) : [];

        if (signature.changeSetSignatures === undefined) return held;

        return signature.changeSetSignatures.map(keyId => {
            const named = held.find(given => get(given, 'keyId') === keyId);

            if (named === undefined)
                throw new POIError(
                    `The signature of the commit '${this.id}' by '${signature.keyId}' covers a signature of its change set by '${keyId}', which the commit does not hold here!`,
                );

            return named;
        });
    }

    /** Whether the given signature of this commit covers every signature of its change set it holds, in any order (`CoversEveryChangeSetSignature`). */
    public coversEveryChangeSetSignature(signature: RoleSignature): boolean {
        if (signature.changeSetSignatures === undefined) return true;

        const held = this.changeSet === undefined ? [] : ChangeSet.parse(this.changeSet).signatures;

        return (
            signature.changeSetSignatures.length === held.length &&
            held.every(given => signature.changeSetSignatures?.includes(given.keyId) === true)
        );
    }

    /** Verifies one signature with a trusted key, refusing one by another key. */
    public verifySignature(signature: RoleSignature, key: POIPublicKey): void {
        if (signature.keyId !== key.id) throw new POIError('The signature key ID does not match the trusted key ID.');

        verifySignature(signature.algorithm, key.key, this.signingBytes(signature), signature.value);
    }

    /** The description of its change set, in its first language. */
    public get description(): string | undefined {
        const description = this.changeSet === undefined ? undefined : get(this.changeSet, 'description');
        return isObject(description) && typeof Object.values(description)[0] === 'string'
            ? (Object.values(description)[0] as string)
            : undefined;
    }

    /** Whether this commit is a two-parent merge commit (5.3). */
    public get isMerge(): boolean {
        return this.parentIds.length === 2;
    }

    /** Returns a copy of this commit with the additional signatures appended (keeping its `@id`). */
    public withSignatures(additional: readonly RoleSignature[]): Commit {
        if (additional.length === 0) return this;
        const combined = [
            ...this.signatures,
            ...additional.filter(sig => !this.signatures.some(held => sameRoleSignature(held, sig))),
        ];
        if (combined.length === this.signatures.length) return this;
        const updated: JSONObject = { ...this.json, signatures: combined.map(sig => sig.json) };
        return new Commit(
            this.id,
            this.roamingNetworkId,
            this.revision,
            this.eTags,
            this.epoch,
            this.parentIds,
            this.changeSet,
            combined,
            this.identificationHash,
            this.profiles,
            updated,
        );
    }

    /** The leaf of the commit in the tree of the commits of a checkpoint (10.1): `{commitId, eTags, revision}`. */
    public checkpointLeaf(): JSONObject {
        return { commitId: this.id, eTags: [...(this.json['eTags'] as JSONValue[])], revision: this.revision };
    }
}

export { isArray };
