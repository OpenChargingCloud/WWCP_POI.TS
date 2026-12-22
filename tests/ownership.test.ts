import { createPrivateKey, sign } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { defined } from './helpers.ts';
import { specification } from './conformance.ts';

import { applyChangeSet, checkOwnership } from '../src/history/apply.ts';
import { ChangeSet, CHANGE_SET_CONTEXT, changeSetIdentification, type ChangeSetSignature } from '../src/history/changeSet.ts';
import { etagToJSON } from '../src/etags.ts';
import type { JSONObject } from '../src/json/value.ts';
import { RoamingNetwork, ROAMING_NETWORK_CONTEXT } from '../src/network/roamingNetwork.ts';
import { SigningKeyCertificate } from '../src/proofs/signingKeyCertificate.ts';

// The roaming network operator signs in place of a party without signing keys (SPECIFICATION.md section 4.1), e.g. the
// certificates of a conformity assessment body not taking part, by a signing key that may sign `party`, the usage of
// everything it owns, as the examples certify its keys, or the usage of what it changes (csharp-review 13).
// Signed here with the Ed25519 keys of section 6, whose private seeds the specification gives: the identity key of DE*RNO
// certifies a signing key for one usage alone, and that key signs a certificate of the BSI, which has no keys.

const CREATED = '2026-10-17T00:00:00.000Z';
const T0 = '2026-10-25T12:00:00.000Z';

/** A key of section 6 with its private seed. */
const key = (keyId: string): { id: string; cose: string; seed: string } => {
    const vector = defined(
        specification.signatures.find(signature => signature.keyId.startsWith(keyId)),
        `The key ${keyId} of section 6`,
    );
    return { id: vector.keyId, cose: vector.coseKey, seed: defined(vector.privateSeed, `The private seed of ${keyId}`) };
};

const IDENTITY = key('1ef48003');
const SIGNING = key('06c3b3e2');

/** An Ed25519 signature by the given private seed, in Base64. */
const signedBy = (seed: string, bytes: Uint8Array): string =>
    sign(
        null,
        bytes,
        createPrivateKey({
            key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(seed, 'hex')]),
            format: 'der',
            type: 'pkcs8',
        }),
    ).toString('base64');

/** A signing key of DE*RNO its identity key certifies: for the usages given, valid as given. */
interface Certified {
    readonly key: { readonly id: string; readonly cose: string };
    readonly usages: readonly string[];
    readonly notBefore?: string;
    readonly notAfter?: string;
}

/**
 * A roaming network whose operator DE*RNO certified its signing key for the given usage alone, and the other signing keys
 * given, with the BSI without keys.
 */
function network(usage: string, ...others: Certified[]): RoamingNetwork {
    const certificateOf = ({ key: signing, usages, notBefore, notAfter }: Certified): JSONObject => {
        const certificate: JSONObject = {
            roamingNetworkOperatorId: 'DE*RNO',
            signingKey: {
                '@id': signing.id,
                key: signing.cose,
                ...(notBefore === undefined ? {} : { notBefore }),
                ...(notAfter === undefined ? {} : { notAfter }),
                usages: [...usages],
            },
            signedAt: CREATED,
            algorithm: 'Ed25519',
            keyId: IDENTITY.id,
            value: 'AA==',
        };

        certificate['value'] = signedBy(IDENTITY.seed, SigningKeyCertificate.parse(certificate).signingBytes());

        return certificate;
    };

    // In the order of the @ids of their signing keys, as the content holds them.
    const certificates = [{ key: SIGNING, usages: [usage] }, ...others]
        .sort((left, right) => (left.key.id < right.key.id ? -1 : 1))
        .map(certificateOf);

    return RoamingNetwork.parse({
        '@context': ROAMING_NETWORK_CONTEXT,
        '@id': 'rn1',
        operator: {
            '@id': 'DE*RNO',
            identityKeys: [{ '@id': IDENTITY.id, key: IDENTITY.cose }],
            signingKeyCertificates: certificates,
            created: CREATED,
            lastChange: CREATED,
        },
        conformityAssessmentBodies: [{ '@id': 'BSI', name: { en: 'BSI' }, created: CREATED, lastChange: CREATED }],
        created: CREATED,
        lastChange: CREATED,
    });
}

/** A change set of the given changes, created at T0, signed by the given keys of section 6. */
function changeSetOf(
    before: RoamingNetwork,
    changes: JSONObject[],
    signers: ReadonlyArray<{ readonly id: string; readonly seed: string }>,
    after = before,
): ChangeSet {
    const eTags = before.changeSetETags().map(eTag => etagToJSON(eTag));
    const json: JSONObject = {
        '@context': CHANGE_SET_CONTEXT,
        roamingNetworkId: 'rn1',
        createdAt: T0,
        changes,
        beforeETags: eTags,
        afterETags: after.changeSetETags().map(eTag => etagToJSON(eTag)),
    };

    json['@id'] = changeSetIdentification(json);

    const unsigned = ChangeSet.parse(json);

    json['signatures'] = signers.map(signer => {
        const signature: ChangeSetSignature = { algorithm: 'Ed25519', keyId: signer.id, value: '' };
        return { ...signature, value: signedBy(signer.seed, unsigned.signingBytes(signature)) };
    });

    return ChangeSet.parse(json);
}

/** A change set adding a certificate to the BSI, signed by the signing key of DE*RNO, or by the keys given. */
const addCertificate = (before: RoamingNetwork, signers = [SIGNING]): ChangeSet =>
    changeSetOf(
        before,
        [
            {
                kind: 'Add',
                entityType: 'ConformityCertificate',
                entityId: 'BSI:2026-0001',
                newValue: { '@id': 'BSI:2026-0001' },
                parentEntityType: 'ConformityAssessmentBody',
                parentEntityId: 'BSI',
            },
        ],
        signers,
    );

describe('The roaming network operator in place of a party without signing keys (4.1)', () => {
    it("signs by a key that may sign 'party', as its keys usually do, or the usage of what it changes", () => {
        const byParty = network('party');
        const byCertificates = network('certificates');

        expect(() => {
            checkOwnership(byParty, addCertificate(byParty));
        }).not.toThrow();
        expect(() => {
            checkOwnership(byCertificates, addCertificate(byCertificates));
        }).not.toThrow();
    });

    it('not by a key naming neither', () => {
        const byInfrastructure = network('infrastructure');

        // In the words of WWCP_POI3 (TransparencyTests): who signs in the place of the BSI, and what its key may sign.
        expect(() => {
            checkOwnership(byInfrastructure, addCertificate(byInfrastructure));
        }).toThrow(
            "Change 0: Add of the ConformityCertificate 'BSI:2026-0001' needs a signature by a signing key of the roaming network operator 'DE*RNO' that may sign 'certificates' or 'party'!",
        );
    });

    it('named as the roaming network operator signing in its place, when no key signed', () => {
        const byParty = network('party');

        expect(() => {
            checkOwnership(byParty, addCertificate(byParty, []));
        }).toThrow(
            "Change 0: Add of the ConformityCertificate 'BSI:2026-0001' needs a signature by a signing key of the roaming network operator 'DE*RNO'!",
        );
    });
});

// What the roaming network operator owns itself (SPECIFICATION.md section 4.1), refused in the words of WWCP_POI3
// (`TryCheckOwners`): each kind of key on its own, a signing key named with `party`, the usage of all it owns, where one of
// its signing keys signed that may not sign it.
describe('The roaming network operator signing what it owns (4.1)', () => {
    const removeBSI: JSONObject = {
        kind: 'Remove',
        entityType: 'ConformityAssessmentBody',
        entityId: 'BSI',
        oldValue: { '@id': 'BSI', name: { en: 'BSI' }, created: CREATED, lastChange: CREATED },
    };
    const certificates: JSONObject = {
        kind: 'UpdateProperty',
        entityType: 'RoamingNetworkOperator',
        entityId: 'DE*RNO',
        propertyName: 'signingKeyCertificates',
        newValue: [],
    };

    it("by a signing key that may sign 'party'", () => {
        const byParty = network('party');

        expect(() => {
            checkOwnership(byParty, changeSetOf(byParty, [removeBSI], [SIGNING]));
        }).not.toThrow();
    });

    it('not by no key, nor by a key naming another usage alone', () => {
        const byParty = network('party');
        const byInfrastructure = network('infrastructure');

        expect(() => {
            checkOwnership(byParty, changeSetOf(byParty, [removeBSI], []));
        }).toThrow(
            "Change 0: Remove of the ConformityAssessmentBody 'BSI' needs a signature by a signing key of the roaming network operator 'DE*RNO'!",
        );
        expect(() => {
            checkOwnership(byInfrastructure, changeSetOf(byInfrastructure, [removeBSI], [SIGNING]));
        }).toThrow(
            "Change 0: Remove of the ConformityAssessmentBody 'BSI' needs a signature by a signing key of the roaming network operator 'DE*RNO' that may sign 'party'!",
        );
    });

    it('the certificates of its signing keys by a key of either kind, each named on its own, an identity key signing past its owners', () => {
        const byParty = network('party');
        const byInfrastructure = network('infrastructure');

        expect(() => {
            checkOwnership(byParty, changeSetOf(byParty, [certificates], []));
        }).toThrow(
            "Change 0: UpdateProperty of the RoamingNetworkOperator 'DE*RNO' ('signingKeyCertificates') needs a signature by a signing key of the roaming network operator 'DE*RNO' or an identity key of the roaming network operator 'DE*RNO'!",
        );
        expect(() => {
            checkOwnership(byInfrastructure, changeSetOf(byInfrastructure, [certificates], [SIGNING]));
        }).toThrow(
            "Change 0: UpdateProperty of the RoamingNetworkOperator 'DE*RNO' ('signingKeyCertificates') needs a signature by a signing key of the roaming network operator 'DE*RNO' that may sign 'party' or an identity key of the roaming network operator 'DE*RNO'!",
        );
        expect(() => {
            checkOwnership(byInfrastructure, changeSetOf(byInfrastructure, [certificates], [IDENTITY]));
        }).toThrow("Change 0: the RoamingNetworkOperator 'DE*RNO' must keep at least one of its signingKeyCertificates!");
    });
});

// Every signature of a change set by a key of a party of the version is by one valid at its createdAt, also one besides
// the signatures of its owners, as WWCP_POI takes it (`TryGetSigners`; SPECIFICATION.md 4.1, 4.2; D8 of
// WWCPPOIConformanceTests): only a new identity key, proving its possession, may be one valid later.

describe('Every signature by a key of a party valid at the createdAt of its change set', () => {
    const OTHER = key('ea671729');

    it('also one besides the signature of its owner', () => {
        const valid = network('party', { key: OTHER, usages: ['party'] });
        const expired = network('party', { key: OTHER, usages: ['party'], notAfter: '2026-10-25T11:59:59.999Z' });
        const later = network('party', { key: OTHER, usages: ['party'], notBefore: '2026-10-25T12:00:00.001Z' });

        expect(() => {
            checkOwnership(valid, addCertificate(valid, [SIGNING, OTHER]));
        }).not.toThrow();

        for (const version of [expired, later])
            expect(() => {
                checkOwnership(version, addCertificate(version, [SIGNING, OTHER]));
            }).toThrow(`Signature 1: the key '${OTHER.id}' of the RoamingNetworkOperator 'DE*RNO' is not valid at ${T0}!`);
    });

    it('but a new identity key, which proves its possession only, also before its notBefore', () => {
        const before = network('party');
        const NEW = key('a287cebc');
        const SIGNS = key('8cb46c0f');

        const added = changeSetOf(
            before,
            [
                {
                    kind: 'Add',
                    entityType: 'ChargingStationOperator',
                    entityId: 'DE*GEF',
                    newValue: {
                        '@id': 'DE*GEF',
                        name: { en: 'DE*GEF' },
                        signingKeys: [{ '@id': SIGNS.id, key: SIGNS.cose }],
                        identityKeys: [{ '@id': NEW.id, key: NEW.cose, notBefore: '2026-11-01T00:00:00.000Z' }],
                    },
                },
            ],
            [SIGNING, NEW],
        );

        expect(() => {
            checkOwnership(before, added);
        }).not.toThrow();
    });
});

describe('holder-scoped renewal and party recovery under a two-holder quorum', () => {
    const beta = key('a287cebc');
    const betaSigning = key('ea671729');
    const replacement = key('8cb46c0f');
    const identity = (holder: string, signer: typeof IDENTITY): JSONObject => ({ '@id': signer.id, key: signer.cose, holder });
    function certify(holder: string, issuer: typeof IDENTITY, signer: typeof SIGNING, signedAt = CREATED): JSONObject {
        const raw: JSONObject = {
            roamingNetworkOperatorId: 'DE*RNO',
            signingKey: identity(holder, signer),
            signedAt,
            algorithm: 'Ed25519',
            keyId: issuer.id,
            value: 'AA==',
        };
        return { ...raw, value: signedBy(issuer.seed, SigningKeyCertificate.parse(raw).signingBytes()) };
    }
    const alphaCert = certify('Alpha', IDENTITY, SIGNING);
    const betaCert = certify('Beta', beta, betaSigning);
    const renewed = certify('Alpha', IDENTITY, replacement, T0);
    const before = RoamingNetwork.parse({
        '@context': ROAMING_NETWORK_CONTEXT,
        '@id': 'rn1',
        created: CREATED,
        lastChange: CREATED,
        operator: {
            '@id': 'DE*RNO',
            minConsensus: 2,
            created: CREATED,
            lastChange: CREATED,
            identityKeys: [identity('Alpha', IDENTITY), identity('Beta', beta)],
            signingKeyCertificates: [alphaCert, betaCert],
        },
        conformityAssessmentBodies: [{ '@id': 'BSI', name: { en: 'BSI' }, created: CREATED, lastChange: CREATED }],
    });
    const rotation = (newValue: JSONObject[]): JSONObject => ({
        kind: 'UpdateProperty',
        entityType: 'RoamingNetworkOperator',
        entityId: 'DE*RNO',
        propertyName: 'signingKeyCertificates',
        newValue,
    });

    it('permits renewal by the affected holder identity and requires quorum for another holder', () => {
        const own = rotation([renewed, betaCert]);
        const both = rotation([renewed, certify('Beta', beta, betaSigning, T0)]);
        const verify = (change: JSONObject, ...signers: (typeof IDENTITY)[]): void => {
            checkOwnership(before, changeSetOf(before, [change], signers));
        };
        verify(own, IDENTITY);
        const after = RoamingNetwork.parse({
            ...before.content,
            lastChange: T0,
            operator: {
                ...(before.content['operator'] as JSONObject),
                lastChange: T0,
                signingKeyCertificates: [renewed, betaCert],
            },
        });
        const accepted = applyChangeSet(before, changeSetOf(before, [own], [IDENTITY], after));
        expect(accepted.matchesCommitETags(after.eTags())).toBe(true);
        verify(both, IDENTITY, beta);
        expect(() => {
            verify(own, beta);
        }).toThrow(/2 holders/);
        expect(() => {
            verify(own, SIGNING);
        }).toThrow(/2 holders/);
        expect(() => {
            verify(both, IDENTITY);
        }).toThrow(/2 holders/);
        expect(() => {
            verify(rotation([renewed]), IDENTITY);
        }).toThrow(/2 holders/);
        expect(() => {
            verify(rotation([alphaCert, betaCert]), IDENTITY);
        }).toThrow(/2 holders/);
        // Its holder decides it, as WWCP_POI3 reads it (OwnSigningKeysHolderOf); the signature of a certificate is checked
        // where the version is read, which refuses a forged one.
        const forged = { ...renewed, value: 'AA==' };
        verify(rotation([forged, betaCert]), IDENTITY);
        expect(() =>
            RoamingNetwork.parse({
                ...before.content,
                lastChange: T0,
                operator: {
                    ...(before.content['operator'] as JSONObject),
                    lastChange: T0,
                    signingKeyCertificates: [forged, betaCert],
                },
            }),
        ).toThrow();
        expect(() => {
            verify(
                {
                    kind: 'RemoveProperty',
                    entityType: 'RoamingNetworkOperator',
                    entityId: 'DE*RNO',
                    propertyName: 'signingKeyCertificates',
                },
                IDENTITY,
            );
        }).toThrow(/2 holders/);
        expect(() => {
            verify(rotation([certify('Beta', IDENTITY, replacement), betaCert]), IDENTITY);
        }).toThrow();
    });

    it('requires the prior identity quorum for signing key recovery on behalf of another party', () => {
        const recovery: JSONObject = {
            kind: 'UpdateProperty',
            entityType: 'ConformityAssessmentBody',
            entityId: 'BSI',
            propertyName: 'signingKeys',
            newValue: [{ '@id': replacement.id, key: replacement.cose }],
        };
        checkOwnership(before, changeSetOf(before, [recovery], [IDENTITY, beta]));
        for (const signers of [[IDENTITY], [beta], [SIGNING, betaSigning]])
            expect(() => {
                checkOwnership(before, changeSetOf(before, [recovery], signers));
            }).toThrow();
        expect(() => {
            checkOwnership(before, changeSetOf(before, [rotation([renewed, betaCert]), recovery], [IDENTITY]));
        }).toThrow();
    });
});
