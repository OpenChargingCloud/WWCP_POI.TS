import { describe, expect, it } from 'vitest';

import { defined, readJSON } from './helpers.ts';

import { Commit } from '../src/history/commit.ts';
import { Checkpoint, commitsRoot } from '../src/history/checkpoint.ts';
import { merkleTreeHeadToJSON } from '../src/merkle.ts';
import { EpochProfiles, sameEpoch } from '../src/history/epoch.ts';
import { canonicalJSONBytes } from '../src/json/canonical.ts';
import { hash } from '../src/crypto/hash.ts';
import { toHex } from '../src/encoding/text.ts';
import { without, type JSONObject, type JSONValue } from '../src/json/value.ts';

// The profiles of an epoch identify the genesis of the epoch and the final checkpoint naming it as WWCP_POI3 writes them
// again (RoamingNetworkEpochProfiles.ToJSON(Embedded: true)): without their context, every property named, the signature
// algorithms each once in their ordinal order, an absent list as the empty one, [] (every signature algorithm). So a genesis or checkpoint
// identified over profiles leaving the list out is refused, as WWCP_POI3 refuses it.

const genesis2 = readJSON('published/QA-epoch-2-genesis.json') as JSONObject;
const commit2 = Commit.parse(genesis2['commit']);
const profiles2 = (genesis2['epoch'] as JSONObject)['profiles'] as JSONObject;

/** Profiles as given: those of the epoch 2 of QA, without their list of signature algorithms, and with the given ones besides. */
const givenProfiles = (more: JSONObject = {}): JSONObject => ({ ...without(profiles2, 'signatureAlgorithms'), ...more });

/** The genesis of an epoch 3 of the given profiles, identified over its content as given. */
function genesisIdentifiedAsGiven(profiles: JSONObject): JSONObject {
    const content: JSONObject = {
        '@context': 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/commit/v3',
        roamingNetworkId: commit2.roamingNetworkId,
        revision: 0,
        eTags: defined(commit2.json['eTags']),
        epoch: 3,
        profiles,
    };
    return { '@id': toHex(hash('sha512', canonicalJSONBytes(content))), ...content };
}

const refusal = (check: () => unknown): string => {
    try {
        check();
    } catch (e) {
        return e instanceof Error ? e.message : String(e);
    }
    return 'taken';
};

describe('The profiles of an epoch, as WWCP_POI3 writes them', () => {
    it('reads an absent list of signature algorithms as the empty one, and writes it as []', () => {
        const profiles = EpochProfiles.parse(givenProfiles());

        expect(profiles.signatureAlgorithms).toEqual([]);
        expect(profiles.toJSON()['signatureAlgorithms']).toEqual([]);
        expect(
            sameEpoch(
                { number: 3, profiles },
                { number: 3, profiles: EpochProfiles.parse(givenProfiles({ signatureAlgorithms: [] })) },
            ),
        ).toBe(true);
    });

    it('keeps the signature algorithms each once, in their ordinal order, as WWCP_POI3 does', () => {
        const given = EpochProfiles.parse(
            givenProfiles({ signatureAlgorithms: ['ML-DSA-87', 'Ed25519', 'ML-DSA-65', 'ES256', 'ML-DSA-87'] }),
        );

        // Ordinal: 'ES256' before 'Ed25519', as 'S' comes before 'd'.
        expect(given.signatureAlgorithms).toEqual(['ES256', 'Ed25519', 'ML-DSA-65', 'ML-DSA-87']);
        expect(given.toJSON()['signatureAlgorithms']).toEqual(['ES256', 'Ed25519', 'ML-DSA-65', 'ML-DSA-87']);
        expect(
            sameEpoch(
                { number: 3, profiles: given },
                {
                    number: 3,
                    profiles: EpochProfiles.parse(
                        givenProfiles({ signatureAlgorithms: ['ES256', 'Ed25519', 'ML-DSA-65', 'ML-DSA-87'] }),
                    ),
                },
            ),
        ).toBe(true);
    });

    it('refuses a genesis of profiles it can not read as invalid profiles of the epoch', () => {
        const genesis = Commit.genesisOf(commit2.roamingNetworkId, defined(commit2.json['eTags']), {
            number: 3,
            profiles: EpochProfiles.parse(givenProfiles()),
        });

        expect(refusal(() => Commit.parse({ ...genesis.json, profiles: givenProfiles({ extra: true }) }))).toBe(
            "Invalid profiles of the epoch: Unknown profile 'extra' of an epoch!",
        );
        expect(refusal(() => Commit.parse({ ...genesis.json, profiles: givenProfiles({ signatureAlgorithms: ['RS1'] }) }))).toBe(
            "Invalid profiles of the epoch: 'RS1' is no signature algorithm this implementation signs with!",
        );
    });

    it('identifies the genesis of an epoch over its signature algorithms each once, in their ordinal order', () => {
        const genesis = Commit.genesisOf(commit2.roamingNetworkId, defined(commit2.json['eTags']), {
            number: 3,
            profiles: EpochProfiles.parse(givenProfiles({ signatureAlgorithms: ['ML-DSA-65', 'ML-DSA-87'] })),
        });

        // Given in another order or one named twice, it is the same genesis, identified over the profiles as written.
        for (const signatureAlgorithms of [
            ['ML-DSA-87', 'ML-DSA-65'],
            ['ML-DSA-65', 'ML-DSA-87', 'ML-DSA-65'],
        ])
            expect(Commit.parse({ ...genesis.json, profiles: givenProfiles({ signatureAlgorithms }) }).id).toBe(genesis.id);

        // Identified over them as given: refused.
        const asGiven = genesisIdentifiedAsGiven(givenProfiles({ signatureAlgorithms: ['ML-DSA-87', 'ML-DSA-65'] }));
        expect(refusal(() => Commit.parse(asGiven))).toBe(
            `The commit identification '${toHex(hash('sha512', canonicalJSONBytes(without(asGiven, '@id'))))}' is not the one of its content, '${genesis.id}'!`,
        );
    });

    it('identifies the genesis of an epoch over its profiles as written: an absent list as [], no context', () => {
        // Identified over the profiles as written, it is the genesis of the epoch, whether the list is given or left out.
        const genesis = Commit.genesisOf(commit2.roamingNetworkId, defined(commit2.json['eTags']), {
            number: 3,
            profiles: EpochProfiles.parse(givenProfiles()),
        });
        const leftOut = { ...genesis.json, profiles: givenProfiles() };

        expect(Commit.parse(leftOut).id).toBe(genesis.id);

        // Identified over the profiles as given, leaving the list out or naming their context: refused.
        for (const profiles of [
            givenProfiles(),
            givenProfiles({
                '@context': 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/epochProfiles/v1',
                signatureAlgorithms: [],
            }),
        ]) {
            const asGiven = genesisIdentifiedAsGiven(profiles);
            expect(refusal(() => Commit.parse(asGiven))).toBe(
                `The commit identification '${toHex(hash('sha512', canonicalJSONBytes(without(asGiven, '@id'))))}' is not the one of its content, '${genesis.id}'!`,
            );
        }
    });

    it('identifies a final checkpoint over the next epoch as written', () => {
        const content: JSONObject = {
            '@context': 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/checkpoint/v1',
            roamingNetworkId: commit2.roamingNetworkId,
            epoch: 2,
            sequence: 1,
            previousId: 'ab'.repeat(64),
            commitId: commit2.id,
            revision: 0,
            eTags: defined(commit2.json['eTags']),
            commits: merkleTreeHeadToJSON({ size: 1, root: commitsRoot([commit2], 'sha512') }),
            createdAt: '2026-10-26T03:00:00.000Z',
            final: true,
        };

        const asWritten = { ...content, next: { epoch: 3, profiles: { ...givenProfiles(), signatureAlgorithms: [] } } };
        const id = toHex(hash('sha512', canonicalJSONBytes(asWritten)));

        // Its next epoch leaving the list out: the same checkpoint.
        expect(Checkpoint.parse({ '@id': id, ...content, next: { epoch: 3, profiles: givenProfiles() } }).id).toBe(id);

        // Identified over the next epoch as given, leaving the list out: refused.
        const asGiven = { ...content, next: { epoch: 3, profiles: givenProfiles() } };
        const givenId = toHex(hash('sha512', canonicalJSONBytes(asGiven)));

        expect(refusal(() => Checkpoint.parse({ '@id': givenId, ...asGiven }))).toBe(
            `The checkpoint identification '${givenId}' is not the one of its content, '${id}'!`,
        );
    });
});

describe('The epoch before, as WWCP_POI3 reads and writes it', () => {
    // The first checkpoint of an epoch 3, naming the final checkpoint of the epoch 2 before it (11.3).
    const content: JSONObject = {
        '@context': 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/checkpoint/v1',
        roamingNetworkId: commit2.roamingNetworkId,
        epoch: 3,
        sequence: 0,
        commitId: commit2.id,
        revision: 0,
        eTags: defined(commit2.json['eTags']),
        commits: merkleTreeHeadToJSON({ size: 1, root: commitsRoot([commit2], 'sha512') }),
        createdAt: '2026-10-26T03:00:00.000Z',
    };

    const link: JSONObject = { epoch: 2, checkpointId: 'cd'.repeat(64), eTags: defined(commit2.json['eTags']) };

    const identified = (previous: JSONObject): string => toHex(hash('sha512', canonicalJSONBytes({ ...content, previous })));
    const parsed = (previous: JSONValue, over: JSONObject = link): string =>
        refusal(() => Checkpoint.parse({ '@id': identified(over), ...content, previous }));

    it('identifies a checkpoint over the epoch before as written: without its context', () => {
        const withContext = { '@context': 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/epochLink/v1', ...link };

        expect(parsed(link)).toBe('taken');
        expect(parsed(withContext)).toBe('taken');

        // Identified over the epoch before as given, naming its context: refused.
        expect(parsed(withContext, withContext)).toBe(
            `The checkpoint identification '${identified(withContext)}' is not the one of its content, '${identified(link)}'!`,
        );
    });

    it('refuses an epoch before naming a property it does not have, first, as WWCP_POI3 21d915f refuses it', () => {
        expect(parsed({ ...link, comment: 'more' })).toBe("The epoch before must not name the property 'comment'!");
        expect(parsed({ ...link, epoch: 0, comment: 'more' })).toBe("The epoch before must not name the property 'comment'!");
    });

    it('refuses an epoch before that is not { epoch, checkpointId, eTags }, in the words of WWCP_POI3', () => {
        const malformed = 'The epoch before must be { epoch, checkpointId, eTags }!';

        expect(parsed('2')).toBe(malformed);
        expect(parsed({ ...link, epoch: 0 })).toBe(malformed);
        expect(parsed({ ...link, epoch: '2' })).toBe(malformed);
        expect(parsed({ ...link, checkpointId: 'CD'.repeat(64) })).toBe(malformed);
        expect(parsed({ ...link, checkpointId: 'cd'.repeat(20) })).toBe(malformed);
        expect(parsed({ ...link, eTags: [] })).toBe(malformed);
        expect(parsed({ ...link, '@context': 'https://example.org/epochLink' })).toBe(
            "The JSON-LD context of the epoch before must be 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/epochLink/v1'!",
        );
        expect(parsed({ ...link, eTags: [['json', 'sha512', 'base64', 'AA==']] })).toBe(
            "Invalid epoch before: An ETag of a change set, commit or checkpoint must be written in hex, not in 'base64'!",
        );
    });
});
