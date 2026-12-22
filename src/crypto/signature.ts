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
import {
    algorithmByName,
    verifyWith,
    KEY_TYPE_AKP,
    KEY_TYPE_EC2,
    KEY_TYPE_OKP,
    KEY_TYPE_RSA,
    type CoseAlgorithm,
    type CoseKey,
    type RsaPublicKey,
} from '@vanaheimr/cose';

import { bytesEqual, fromBase64 } from '../encoding/text.ts';
import { POIError } from '../errors.ts';

/**
 * The signature algorithms POI accepts, by their COSE names as Styx writes them (SPECIFICATION.md section 4).
 * ECDSA signs the digest of the signature input, deterministically (RFC 6979), its value the concatenation `r ‖ s`;
 * EdDSA and ML-DSA sign the signature input itself, Ed448 with an empty context, ML-DSA in its pure variant. ML-DSA-44-Ed25519
 * is the composite MLDSA44-Ed25519-SHA512 of RFC 10073, valid only where both components are, its key and signature the
 * ML-DSA-44 one followed by the Ed25519 one. RSA keys are at least 2048 bits wide; RSASSA-PSS takes MGF1 of its hash and any
 * salt as long as that hash, RSASSA-PKCS1-v1_5 hashes the signature input as RFC 8017 does (WWCP_POI3 04e3eb7).
 */
export const SIGNATURE_ALGORITHMS = [
    'Ed25519',
    'Ed448',
    'EdDSA',
    'ES256',
    'ES384',
    'ES512',
    'ES256K',
    'ESP256',
    'ESP384',
    'ESP512',
    'ESB256',
    'ESB320',
    'ESB384',
    'ESB512',
    'ML-DSA-44',
    'ML-DSA-65',
    'ML-DSA-87',
    'ML-DSA-44-Ed25519',
    'PS256',
    'PS384',
    'PS512',
    'RS256',
    'RS384',
    'RS512',
] as const;

export type SignatureAlgorithm = (typeof SIGNATURE_ALGORITHMS)[number];

/** Additional restriction on a verified signature before it can count towards a quorum. */
export type SignatureConstraint = (
    signature: { readonly algorithm: string; readonly signedAt: number; readonly keyId: string },
    key: CoseKey,
) => boolean;

/** The width of the public key in bytes: that of its modulus for an RSA key, else the bytes `verifyWith` takes. */
export function verificationKeyLength(key: CoseKey, name: string): number {
    const publicKey = publicKeyOf(key, signatureAlgorithm(name));
    return publicKey instanceof Uint8Array ? publicKey.length : unsignedLength(publicKey.n);
}

/** The width of an unsigned big-endian integer without its leading zero bytes. */
function unsignedLength(bytes: Uint8Array): number {
    const first = bytes.findIndex(byte => byte !== 0);
    return first < 0 ? 0 : bytes.length - first;
}

/** The public key as bytes, to compare it: those `verifyWith` takes, or for an RSA key `n` and `e`, each after its length. */
function publicKeyIdentity(publicKey: Uint8Array | RsaPublicKey): Uint8Array {
    if (publicKey instanceof Uint8Array) return publicKey;
    const identity = new Uint8Array(8 + publicKey.n.length + publicKey.e.length);
    const view = new DataView(identity.buffer);
    view.setUint32(0, publicKey.n.length);
    identity.set(publicKey.n, 4);
    view.setUint32(4 + publicKey.n.length, publicKey.e.length);
    identity.set(publicKey.e, 8 + publicKey.n.length);
    return identity;
}

/** The COSE algorithm of a name, refusing a name that is not canonical, e.g. `es256`. */
export function signatureAlgorithm(name: string): CoseAlgorithm {
    const algorithm = (SIGNATURE_ALGORITHMS as readonly string[]).includes(name) ? algorithmByName(name) : null;

    if (algorithm?.name !== name)
        throw new POIError(`Unknown or noncanonical signature algorithm '${name}'!`, { code: 'UNSUPPORTED_ALGORITHM' });

    return algorithm;
}

/**
 * The public key `verifyWith` takes: `04 ‖ x ‖ y` of an EC2 key, `x` of an OKP key, `pub` of an AKP key (of ML-DSA or of the
 * composite), `n` and `e` of an RSA key.
 */
function publicKeyOf(key: CoseKey, algorithm: CoseAlgorithm): Uint8Array | RsaPublicKey {
    switch (algorithm.family) {
        case 'ecdsa':
            if (key.keyType !== KEY_TYPE_EC2 || key.x === null || key.y === null)
                throw new POIError(`The algorithm '${algorithm.name}' needs an elliptic curve key with x and y!`, {
                    code: 'SIGNATURE_KEY_MISMATCH',
                });
            return Uint8Array.of(0x04, ...key.x, ...key.y);

        case 'eddsa':
            if (key.keyType !== KEY_TYPE_OKP || key.x === null)
                throw new POIError(`The algorithm '${algorithm.name}' needs an octet key pair!`, {
                    code: 'SIGNATURE_KEY_MISMATCH',
                });
            return key.x;

        case 'mldsa':
        case 'composite':
            if (key.keyType !== KEY_TYPE_AKP || key.pub === null)
                throw new POIError(`The algorithm '${algorithm.name}' needs an algorithm key pair!`, {
                    code: 'SIGNATURE_KEY_MISMATCH',
                });
            if (key.algorithm?.name !== algorithm.name)
                throw new POIError(
                    `The algorithm '${algorithm.name}' differs from the one of its key, '${key.algorithm?.name ?? 'none'}'!`,
                    { code: 'SIGNATURE_KEY_MISMATCH' },
                );
            return key.pub;

        case 'rsapss':
        case 'rsapkcs1':
            if (key.keyType !== KEY_TYPE_RSA || key.n === null || key.e === null)
                throw new POIError(`The algorithm '${algorithm.name}' needs an RSA key with n and e!`, {
                    code: 'SIGNATURE_KEY_MISMATCH',
                });
            return { n: key.n, e: key.e };

        default:
            throw new POIError(`'${algorithm.name}' is no signature algorithm!`, { code: 'UNSUPPORTED_ALGORITHM' });
    }
}

/**
 * Verifies a signature of POI: over the given signature input, by the given public key, with the named algorithm, its
 * value in canonical standard Base64. Throws a POIError unless it is valid.
 */
export function verifySignature(algorithmName: string, publicKey: CoseKey, input: Uint8Array, value: string): void {
    const algorithm = signatureAlgorithm(algorithmName);

    if (publicKey.isPrivate) throw new POIError('Verification requires a public key!', { code: 'SIGNATURE_KEY_MISMATCH' });

    if (publicKey.algorithm !== null && publicKey.algorithm.name !== algorithm.name)
        throw new POIError(
            `The signature algorithm '${algorithm.name}' differs from the algorithm '${publicKey.algorithm.name}' of the key!`,
            { code: 'SIGNATURE_KEY_MISMATCH' },
        );

    let signature: Uint8Array;

    try {
        signature = fromBase64(value);
    } catch {
        throw new POIError('The signature value must be nonempty canonical standard Base64!', { code: 'SIGNATURE_INVALID' });
    }

    if (signature.length === 0)
        throw new POIError('The signature value must be nonempty canonical standard Base64!', { code: 'SIGNATURE_INVALID' });

    const verificationKey = publicKeyOf(publicKey, algorithm);
    const keyBytes = publicKeyIdentity(verificationKey);
    const budget = currentBudget();
    const cached = budget?.signatureCache.get(value);
    // Reuse only the primitive's positive result. Validity, role and authorization stay at each call site.
    if (
        budget !== undefined &&
        cached?.algorithm === algorithmName &&
        cached.curve === publicKey.curve &&
        bytesEqual(cached.key, keyBytes) &&
        bytesEqual(cached.input, input)
    ) {
        budget.cacheHit();
        return;
    }
    budget?.consume('signatureVerifications');
    budget?.algorithms.add(algorithm.name);
    let valid: boolean;

    try {
        valid = verifyWith(algorithm, publicKey.curve, input, signature, verificationKey);
    } catch (e) {
        throw new POIError(`The signature is invalid: ${e instanceof Error ? e.message : String(e)}`, {
            code: 'SIGNATURE_INVALID',
        });
    }

    if (!valid) throw new POIError('The signature is invalid!', { code: 'SIGNATURE_INVALID' });

    // Bound retention independently of the caller's document limit. Never retain mutable views.
    if (budget !== undefined && budget.signatureCache.size < 128 && value.length + keyBytes.length + input.length <= 16_384)
        budget.signatureCache.set(value, {
            algorithm: algorithmName,
            curve: publicKey.curve,
            key: new Uint8Array(keyBytes),
            input: new Uint8Array(input),
        });
}
