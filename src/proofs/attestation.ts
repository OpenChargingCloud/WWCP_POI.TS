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
    requireObject,
    requireString,
    timestampAt,
    toTimestamp,
    CONTEXT_PREFIX,
} from '../common.ts';
import { canonicalJSONBytes } from '../json/canonical.ts';
import { get, isArray, isObject, type JSONObject, type JSONValue } from '../json/value.ts';
import { isLowerHex } from '../encoding/text.ts';
import { verifySignature } from '../crypto/signature.ts';
import { etagToJSON, parseETag, type ETag } from '../etags.ts';
import type { POIPublicKey } from '../keys.ts';
import { POIError } from '../errors.ts';

export const ATTESTATION_CONTEXT = CONTEXT_PREFIX + 'roamingNetwork/attestation/v1';

/** The JSON-LD context a subject of an attestation may name. */
const ATTESTATION_SUBJECT_CONTEXT = CONTEXT_PREFIX + 'roamingNetwork/attestationSubject/v1';

/** The text the given object names, or `undefined` where it names none or another value. */
const textOf = (object: JSONObject, property: string): string | undefined => {
    const value = get(object, property);
    return typeof value === 'string' ? value : undefined;
};

/** How long an attestation is valid at most, from its `signedAt` to its `validUntil` (8.5): 24 hours, in milliseconds. */
export const MAX_ATTESTATION_VALIDITY = 24 * 60 * 60 * 1000;

/**
 * An attestation (SPECIFICATION.md section 8.5): states that a version is the one its signer has, at a point in time, with
 * the `effectiveTree` ETag of one hash algorithm. Small and fresh, unlike a commit signature: valid from its `signedAt`
 * until its `validUntil`, which it must give, at most a day later.
 */
export class Attestation {
    private constructor(
        public readonly roamingNetworkId: string,
        public readonly commitId: string,
        public readonly revision: number,
        public readonly eTag: ETag,
        public readonly role: string,
        public readonly signer: string | undefined,
        public readonly signedAt: number,
        public readonly validUntil: number,
        public readonly subject: JSONObject | undefined,
        public readonly algorithm: string,
        public readonly keyId: string,
        public readonly value: string,
        public readonly json: JSONObject,
    ) {}

    public static parse(value: JSONValue | undefined): Attestation {
        // In the order and words of WWCP_POI3 (RoamingNetworkAttestation.TryParse).
        const json = requireObject(value, 'An attestation');

        checkContext(json, ATTESTATION_CONTEXT, 'the attestation');
        onlyProperties(
            json,
            [
                '@context',
                'roamingNetworkId',
                'commitId',
                'revision',
                'eTag',
                'role',
                'signer',
                'signedAt',
                'validUntil',
                'subject',
                'algorithm',
                'keyId',
                'value',
            ],
            'An attestation',
        );

        const roamingNetworkId = requireString(json, 'roamingNetworkId', 'The roaming network of an attestation');

        const commitId = textOf(json, 'commitId');
        if (commitId === undefined || !isLowerHex(commitId) || ![64, 96, 128].includes(commitId.length))
            throw new POIError('Missing or invalid commit identification!');

        const revision = get(json, 'revision');
        if (typeof revision !== 'number' || !Number.isSafeInteger(revision) || revision < 0)
            throw new POIError('Missing or invalid revision!');

        const eTagJSON = get(json, 'eTag');
        if (!isArray(eTagJSON)) throw new POIError('The ETag must be an effectiveTree ETag in hex!');

        const eTag = parseETag(eTagJSON, true);

        if (eTag.format !== 'effectiveTree') throw new POIError('The ETag must be an effectiveTree ETag in hex!');

        const role = textOf(json, 'role');
        const algorithm = textOf(json, 'algorithm');
        const keyId = textOf(json, 'keyId');
        const signature = textOf(json, 'value');

        if (
            role === undefined ||
            role.length === 0 ||
            algorithm === undefined ||
            algorithm.length === 0 ||
            keyId === undefined ||
            keyId.length === 0 ||
            signature === undefined ||
            signature.length === 0
        )
            throw new POIError('An attestation requires a role, an algorithm, a key identification and a value!');

        const signerJSON = get(json, 'signer');
        if (signerJSON !== undefined && typeof signerJSON !== 'string') throw new POIError('The signer must be a text!');

        const signedAt = timestampAt(json, 'signedAt');
        if (signedAt === undefined) throw new POIError('The signing timestamp must be written as yyyy-MM-ddTHH:mm:ss.fffZ!');

        const validUntil = timestampAt(json, 'validUntil');
        if (validUntil === undefined)
            throw new POIError('The end of the validity must be given, written as yyyy-MM-ddTHH:mm:ss.fffZ!');

        const subject = get(json, 'subject');

        // { entityType, entityId, digest }, and its JSON-LD context, if it names one.
        if (subject !== undefined) {
            const entityType = isObject(subject) ? textOf(subject, 'entityType') : undefined;
            const entityId = isObject(subject) ? textOf(subject, 'entityId') : undefined;
            const digest = isObject(subject) ? textOf(subject, 'digest') : undefined;
            if (
                !isObject(subject) ||
                Object.keys(subject).length !== (get(subject, '@context') === ATTESTATION_SUBJECT_CONTEXT ? 4 : 3) ||
                entityType === undefined ||
                entityType.length === 0 ||
                entityId === undefined ||
                entityId.length === 0 ||
                digest?.length !== 2 * eTag.digest.length ||
                !isLowerHex(digest)
            )
                throw new POIError(
                    'The subject must be { entityType, entityId, digest }, the digest in lowercase hex of the hash algorithm of the ETag!',
                );
        }

        if (validUntil < signedAt) throw new POIError('An attestation is not valid until before it was signed!');

        if (validUntil - signedAt > MAX_ATTESTATION_VALIDITY)
            throw new POIError(
                `An attestation is valid for 24 hours at most, not until ${toTimestamp(validUntil)} when it was signed at ${toTimestamp(signedAt)}!`,
            );

        return new Attestation(
            roamingNetworkId,
            commitId,
            revision,
            eTag,
            role,
            signerJSON,
            signedAt,
            validUntil,
            isObject(subject) ? subject : undefined,
            algorithm,
            keyId,
            signature,
            json,
        );
    }

    /** The signature input (8.5): its fields without `value`, the ETag in hex, with the context. */
    public signingBytes(): Uint8Array {
        const json: JSONObject = {
            '@context': ATTESTATION_CONTEXT,
            algorithm: this.algorithm,
            keyId: this.keyId,
            role: this.role,
            signedAt: toTimestamp(this.signedAt),
            validUntil: toTimestamp(this.validUntil),
            roamingNetworkId: this.roamingNetworkId,
            commitId: this.commitId,
            revision: this.revision,
            eTag: etagToJSON(this.eTag),
        };

        if (this.signer !== undefined) json['signer'] = this.signer;

        if (this.subject !== undefined) json['subject'] = this.subject;

        return canonicalJSONBytes(json);
    }

    /** Verifies the signature with a trusted key, refusing one by another key. */
    public verifySignature(key: POIPublicKey): void {
        if (this.keyId !== key.id) throw new POIError('The attestation is signed by another key.');

        verifySignature(this.algorithm, key.key, this.signingBytes(), this.value);
    }

    /** Whether it is valid at the given point in time: signed then or before, and not after its `validUntil`. */
    public isValidAt(time: number): boolean {
        return this.signedAt <= time && time <= this.validUntil;
    }
}
