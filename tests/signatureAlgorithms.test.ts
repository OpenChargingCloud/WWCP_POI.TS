import { constants, generateKeyPairSync, sign, type KeyObject } from 'node:crypto';

import { describe, expect, it } from 'vitest';
import { CoseAlgorithms, CoseKey, compositePublicKeyFor, compositeSign } from '@vanaheimr/cose';

import { SIGNATURE_ALGORITHMS, verificationKeyLength, verifySignature } from '../src/crypto/signature.ts';
import { EpochProfiles } from '../src/history/epoch.ts';
import { POIPublicKey } from '../src/keys.ts';
import { toBase64, toHex, utf8 } from '../src/encoding/text.ts';

// The 24 signature algorithms of SPECIFICATION.md section 4 since WWCP_POI 04e3eb7: the 17 before, RSA (PS256, PS384, PS512,
// RS256, RS384, RS512) and the composite ML-DSA-44-Ed25519 of RFC 10073.

const INPUT = utf8(
    '{"@context":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/commitSignature/v1","algorithm":"PS256"}',
);

const refusal = (verify: () => void): string => {
    try {
        verify();
    } catch (e) {
        return e instanceof Error ? e.message : String(e);
    }
    return 'taken';
};

const fromBase64URL = (text: string): Uint8Array => new Uint8Array(Buffer.from(text, 'base64url'));

interface RSAKey {
    readonly privateKey: KeyObject;
    readonly key: CoseKey;
}

function rsaKey(bits: number): RSAKey {
    const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: bits });
    const jwk = publicKey.export({ format: 'jwk' });
    return { privateKey, key: CoseKey.fromRsaPublicKey(fromBase64URL(jwk.n ?? ''), fromBase64URL(jwk.e ?? '')) };
}

const RSA_2048 = rsaKey(2048);

const HASHES = { 256: 'sha256', 384: 'sha384', 512: 'sha512' } as const;

/** An RSA signature of the input, of PSS with a salt of the given length or of PKCS #1 v1.5. */
const rsaSignature = (key: KeyObject, bits: 256 | 384 | 512, saltLength?: number): string =>
    toBase64(
        new Uint8Array(
            sign(
                HASHES[bits],
                INPUT,
                saltLength === undefined
                    ? { key, padding: constants.RSA_PKCS1_PADDING }
                    : { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength },
            ),
        ),
    );

// The composite of a fixed ML-DSA-44 seed and Ed25519 key.
const COMPOSITE_PRIVATE = Uint8Array.from({ length: 64 }, (_, index) => index + 1);
const COMPOSITE_KEY = CoseKey.fromAkpPublicKey(
    CoseAlgorithms.MLDSA44_Ed25519,
    compositePublicKeyFor('MLDSA44-Ed25519-SHA512', COMPOSITE_PRIVATE),
);
const compositeSignature = (input: Uint8Array = INPUT): Uint8Array =>
    compositeSign('MLDSA44-Ed25519-SHA512', input, COMPOSITE_PRIVATE);

describe('The signature algorithms of SPECIFICATION.md section 4', () => {
    it('are the 24 of WWCP_POI 04e3eb7', () => {
        expect([...SIGNATURE_ALGORITHMS].sort()).toEqual([
            'ES256',
            'ES256K',
            'ES384',
            'ES512',
            'ESB256',
            'ESB320',
            'ESB384',
            'ESB512',
            'ESP256',
            'ESP384',
            'ESP512',
            'Ed25519',
            'Ed448',
            'EdDSA',
            'ML-DSA-44',
            'ML-DSA-44-Ed25519',
            'ML-DSA-65',
            'ML-DSA-87',
            'PS256',
            'PS384',
            'PS512',
            'RS256',
            'RS384',
            'RS512',
        ]);
    });

    it('may be named by the profiles of an epoch, each once, in their ordinal order', () => {
        const profiles = EpochProfiles.parse({
            ...EpochProfiles.FIRST.toJSON(),
            signatureAlgorithms: ['RS256', 'ML-DSA-44-Ed25519', 'PS512', 'Ed25519'],
        });
        expect(profiles.signatureAlgorithms).toEqual(['Ed25519', 'ML-DSA-44-Ed25519', 'PS512', 'RS256']);
    });
});

describe('RSA signatures (RFC 8017, RFC 8230)', () => {
    it('of RSASSA-PSS are taken with any salt as long as their hash, and two of one input need not be the same', () => {
        for (const bits of [256, 384, 512] as const) {
            const first = rsaSignature(RSA_2048.privateKey, bits, bits / 8);
            const second = rsaSignature(RSA_2048.privateKey, bits, bits / 8);
            expect(first).not.toBe(second);
            expect(
                refusal(() => {
                    verifySignature(`PS${bits}`, RSA_2048.key, INPUT, first);
                }),
            ).toBe('taken');
            expect(
                refusal(() => {
                    verifySignature(`PS${bits}`, RSA_2048.key, INPUT, second);
                }),
            ).toBe('taken');
        }
    });

    it('of RSASSA-PSS are refused with a salt of another length, also of none', () => {
        expect(
            refusal(() => {
                verifySignature('PS256', RSA_2048.key, INPUT, rsaSignature(RSA_2048.privateKey, 256, 20));
            }),
        ).toBe('The signature is invalid!');
        expect(
            refusal(() => {
                verifySignature('PS256', RSA_2048.key, INPUT, rsaSignature(RSA_2048.privateKey, 256, 0));
            }),
        ).toBe('The signature is invalid!');
        expect(
            refusal(() => {
                verifySignature('PS384', RSA_2048.key, INPUT, rsaSignature(RSA_2048.privateKey, 384, 32));
            }),
        ).toBe('The signature is invalid!');
    });

    it('of RSASSA-PKCS1-v1_5 are taken, and refused for another input, hash or padding', () => {
        for (const bits of [256, 384, 512] as const)
            expect(
                refusal(() => {
                    verifySignature(`RS${bits}`, RSA_2048.key, INPUT, rsaSignature(RSA_2048.privateKey, bits));
                }),
            ).toBe('taken');

        const value = rsaSignature(RSA_2048.privateKey, 256);
        expect(
            refusal(() => {
                verifySignature('RS256', RSA_2048.key, utf8('{}'), value);
            }),
        ).toBe('The signature is invalid!');
        expect(
            refusal(() => {
                verifySignature('RS384', RSA_2048.key, INPUT, value);
            }),
        ).toBe('The signature is invalid!');
        expect(
            refusal(() => {
                verifySignature('PS256', RSA_2048.key, INPUT, value);
            }),
        ).toBe('The signature is invalid!');
    });

    it('of a key narrower than 2048 bits are refused', () => {
        const narrow = rsaKey(1024);

        expect(
            refusal(() => {
                verifySignature('PS256', narrow.key, INPUT, rsaSignature(narrow.privateKey, 256, 32));
            }),
        ).toBe(
            'The signature is invalid: An RSA key must have a modulus of at least 2048 bits [RFC 8230, Section 6.1], but this one has 1024 bits!',
        );
        expect(
            refusal(() => {
                verifySignature('RS256', narrow.key, INPUT, rsaSignature(narrow.privateKey, 256));
            }),
        ).toBe(
            'The signature is invalid: An RSA key must have a modulus of at least 2048 bits [RFC 8230, Section 6.1], but this one has 1024 bits!',
        );
    });

    it('need an RSA key, and an RSA key signs with nothing else', () => {
        expect(
            refusal(() => {
                verifySignature('PS256', COMPOSITE_KEY, INPUT, rsaSignature(RSA_2048.privateKey, 256, 32));
            }),
        ).toBe("The signature algorithm 'PS256' differs from the algorithm 'ML-DSA-44-Ed25519' of the key!");
        expect(
            refusal(() => {
                verifySignature('Ed25519', RSA_2048.key, INPUT, rsaSignature(RSA_2048.privateKey, 256, 32));
            }),
        ).toBe("The algorithm 'Ed25519' needs an octet key pair!");
    });

    it('are of a key as wide as its modulus', () => {
        expect(verificationKeyLength(RSA_2048.key, 'PS256')).toBe(256);
    });
});

describe('ML-DSA-44-Ed25519 signatures (RFC 10073, MLDSA44-Ed25519-SHA512)', () => {
    it('are taken where both components verify', () => {
        expect(
            refusal(() => {
                verifySignature('ML-DSA-44-Ed25519', COMPOSITE_KEY, INPUT, toBase64(compositeSignature()));
            }),
        ).toBe('taken');
        expect(verificationKeyLength(COMPOSITE_KEY, 'ML-DSA-44-Ed25519')).toBe(1312 + 32);
    });

    it('are refused where one component does not, or of another length', () => {
        const signature = compositeSignature();

        const mldsaBroken = signature.slice();
        mldsaBroken[0] = (mldsaBroken[0] ?? 0) ^ 1;

        const ed25519Broken = signature.slice();
        ed25519Broken[2420] = (ed25519Broken[2420] ?? 0) ^ 1;

        expect(signature.length).toBe(2420 + 64);
        expect(
            refusal(() => {
                verifySignature('ML-DSA-44-Ed25519', COMPOSITE_KEY, INPUT, toBase64(mldsaBroken));
            }),
        ).toMatch(/^The signature is invalid/);
        expect(
            refusal(() => {
                verifySignature('ML-DSA-44-Ed25519', COMPOSITE_KEY, INPUT, toBase64(ed25519Broken));
            }),
        ).toMatch(/^The signature is invalid/);
        expect(
            refusal(() => {
                verifySignature('ML-DSA-44-Ed25519', COMPOSITE_KEY, INPUT, toBase64(signature.subarray(0, 2420)));
            }),
        ).toMatch(/^The signature is invalid/);
        expect(
            refusal(() => {
                verifySignature('ML-DSA-44-Ed25519', COMPOSITE_KEY, utf8('{}'), toBase64(signature));
            }),
        ).toMatch(/^The signature is invalid/);
    });

    it('need the composite key, not one of ML-DSA-44', () => {
        const mldsa = CoseKey.fromAkpPublicKey(CoseAlgorithms.MLDSA44, (COMPOSITE_KEY.pub ?? new Uint8Array()).subarray(0, 1312));
        expect(
            refusal(() => {
                verifySignature('ML-DSA-44-Ed25519', mldsa, INPUT, toBase64(compositeSignature()));
            }),
        ).toBe("The signature algorithm 'ML-DSA-44-Ed25519' differs from the algorithm 'ML-DSA-44' of the key!");
    });
});

describe('A public key of POI', () => {
    const read = (key: CoseKey): POIPublicKey =>
        POIPublicKey.parse({ '@id': toHex(key.thumbprint('sha256')), key: toBase64(key.toBytes()) });

    it('may be an RSA key or a composite one, and verifies as read', () => {
        const rsa = read(RSA_2048.key);
        const composite = read(COMPOSITE_KEY);

        expect(
            refusal(() => {
                verifySignature('PS512', rsa.key, INPUT, rsaSignature(RSA_2048.privateKey, 512, 64));
            }),
        ).toBe('taken');
        expect(
            refusal(() => {
                verifySignature('ML-DSA-44-Ed25519', composite.key, INPUT, toBase64(compositeSignature()));
            }),
        ).toBe('taken');
    });
});
