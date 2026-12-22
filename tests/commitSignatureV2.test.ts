import { createPrivateKey, createPublicKey, sign } from 'node:crypto';

import { describe, expect, it } from 'vitest';
import { CoseCurves, CoseKey } from '@vanaheimr/cose';

import { asText, defined, readJSON } from './helpers.ts';
import { anchor, commits, following } from './qa.ts';

import { parseJSONObject } from '../src/json/parse.ts';
import { canonicalJSON } from '../src/json/canonical.ts';
import { clone, type JSONObject } from '../src/json/value.ts';
import { fromBase64 } from '../src/encoding/text.ts';
import { verifySignature } from '../src/crypto/signature.ts';
import { RoamingNetwork } from '../src/network/roamingNetwork.ts';
import { ChangeSet } from '../src/history/changeSet.ts';
import { Commit, parseRoleSignature, type RoleSignature } from '../src/history/commit.ts';
import { History } from '../src/history/history.ts';

// A commit signature naming the signatures of the change set it covers (commitSignature/v2, SPECIFICATION.md 5.4 and the
// vector of section 6; WWCP_POI bbe1c59): its input is the commit with exactly those, in its order, and the names as well.

/** The signature input of the leader signature of section 6, as SPECIFICATION.md gives it. */
const INPUT =
    '{"@context":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/commitSignature/v2","algorithm":"Ed25519","changeSetSignatures":["alpha","gamma"],"commit":{"@context":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/commit/v3","@id":"80556c12545e408a7e3ae2dc1e67fd678775d8fc92458d9b6a5b5c20de005476","changeSet":{"@id":"c4ec27782f88544d59e3a778cd3fd165b0cef76eaf868132aebe1c426c1367f1","afterETags":[["json","sha256","hex","e1dd51bdced17d4e18f61fa384ba3a80b1c50348a51d1bda5726ce391cd59dda"],["cbor","sha256","hex","860d40352dbd5e159c29632854d0f3b728fc9519105b64f9eb564defe1ed2838"]],"beforeETags":[["json","sha256","hex","5592afaf5dfcceebc17c8a29f4493e061406f648b76a6fee8b6fe15d553c7108"],["cbor","sha256","hex","567697f19947efa4679a0e401e1e7c5f528ffb7ca0d3d7928d3b2ed02abef52d"]],"changes":[{"entityId":"rn1","entityType":"RoamingNetwork","kind":"UpdateProperty","newValue":"https://rno.example/data","oldValue":null,"propertyName":"dataSource"}],"createdAt":"2026-10-12T12:30:00.000Z","roamingNetworkId":"rn1","signatures":[{"algorithm":"Ed25519","keyId":"alpha","value":"QkFJ/W4Yy4JK0/mQupdWfXkcpCHUtFOu/yA8sVxyrh0D8UlZZGnV/7j8/Xc82OkT+N/hThojdwU9c0zHBvgjBw=="},{"algorithm":"Ed25519","keyId":"gamma","value":"55NArhj/en7gWw91ZOxGjzMvu+FqIDf4ch7qluaFGcMO/v2ZdwjISGUIlX69wEzNwSoovu3ChfwVU9bs7HHDCQ=="}]},"eTags":[["json","sha256","hex","e1dd51bdced17d4e18f61fa384ba3a80b1c50348a51d1bda5726ce391cd59dda"],["cbor","sha256","hex","860d40352dbd5e159c29632854d0f3b728fc9519105b64f9eb564defe1ed2838"],["effectiveTree","sha256","hex","7c1904731924aa204a337b38bc0c3bbd5ed19fe063b7ea997bcbaeb6ed8bdb07"]],"parentIds":["498e076a90b8d71254c017a80d164442abaa99b4d11d4deb9b8c86576917c29a"],"revision":1,"roamingNetworkId":"rn1"},"keyId":"leader","role":"leader","signedAt":"2026-10-12T13:00:00.000Z","signer":"leader.example.org"}';
const VALUE = 'HbXICPFSojEsAljuUhBFu/ap1DMjdt02m91TBpBaW1lScuIcdlWVDIfyqNIbAcbdsDg8zD/fuwYPVnkMiuDrCA==';

const LEADER = CoseKey.fromOkpPublicKey(CoseCurves.Ed25519, fromBase64('d3bocLkzVPKgskwj8qNsxOgOIjIYwbl5Jv3QGDlqK5s='));

/** The Ed25519 private key of the given seed. */
const privateKeyOf = (seed: string): ReturnType<typeof createPrivateKey> =>
    createPrivateKey({
        key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(seed, 'hex')]),
        format: 'der',
        type: 'pkcs8',
    });

const publicKeyOf = (seed: string): CoseKey =>
    CoseKey.fromOkpPublicKey(
        CoseCurves.Ed25519,
        new Uint8Array(createPublicKey(privateKeyOf(seed)).export({ format: 'der', type: 'spki' }).subarray(12)),
    );

const SEEDS: Readonly<Record<string, string>> = {
    alpha: '606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f',
    beta: '707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f',
    gamma: '808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f',
};

const signed = parseJSONObject(INPUT);
const commitOf = (changeSetSignatures: readonly JSONObject[], signatures: readonly JSONObject[]): Commit => {
    const commit = clone(defined(signed['commit'])) as JSONObject;
    const changeSet = commit['changeSet'] as JSONObject;
    changeSet['@context'] = 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/changeSet/v3';
    changeSet['signatures'] = [...changeSetSignatures];
    commit['signatures'] = [...signatures];
    return Commit.parse(commit);
};

const leaderSignature = (changeSetSignatures?: readonly string[]): JSONObject => ({
    role: 'leader',
    signer: 'leader.example.org',
    signedAt: '2026-10-12T13:00:00.000Z',
    algorithm: 'Ed25519',
    keyId: 'leader',
    ...(changeSetSignatures === undefined ? {} : { changeSetSignatures: [...changeSetSignatures] }),
    value: VALUE,
});

const [ALPHA, GAMMA] = ((signed['commit'] as JSONObject)['changeSet'] as JSONObject)['signatures'] as JSONObject[] as [
    JSONObject,
    JSONObject,
];

describe('commitSignature/v2 (5.4)', () => {
    // The signature of beta, which did not come in at the leader, made as alpha and gamma made theirs.
    const unsigned = commitOf([ALPHA, GAMMA], []);
    const changeSet = ChangeSet.parse(unsigned.changeSet);
    const BETA: JSONObject = {
        algorithm: 'Ed25519',
        keyId: 'beta',
        value: sign(
            null,
            changeSet.signingBytes({ algorithm: 'Ed25519', keyId: 'beta', value: '' }),
            privateKeyOf(defined(SEEDS['beta'])),
        ).toString('base64'),
    };

    it('signs the vector of section 6: the commit with the signatures of alpha and gamma it names, whether it holds that of beta or not', () => {
        expect(canonicalJSON(signed)).toBe(INPUT);

        // The signatures of the change set as section 6 gives them, by the keys of their seeds.
        for (const signature of [ALPHA, GAMMA, BETA])
            changeSet.verifySignature(
                { algorithm: 'Ed25519', keyId: asText(signature['keyId']), value: asText(signature['value']) },
                { id: asText(signature['keyId']), key: publicKeyOf(defined(SEEDS[asText(signature['keyId'])])) } as never,
            );

        for (const held of [
            [ALPHA, GAMMA],
            [ALPHA, BETA, GAMMA],
            [GAMMA, BETA, ALPHA],
        ]) {
            const commit = commitOf(held, [leaderSignature(['alpha', 'gamma'])]);
            const signature = defined(commit.signatures[0]);

            expect(commit.id).toBe('80556c12545e408a7e3ae2dc1e67fd678775d8fc92458d9b6a5b5c20de005476');
            expect(new TextDecoder().decode(commit.signingBytes(signature))).toBe(INPUT);
            verifySignature('Ed25519', LEADER, commit.signingBytes(signature), VALUE);

            expect(commit.coversEveryChangeSetSignature(signature)).toBe(held.length === 2);
        }
    });

    it('covers the signatures it names in their order, and only those the commit holds', () => {
        const commit = commitOf([ALPHA, BETA, GAMMA], [leaderSignature(['gamma', 'alpha'])]);

        expect(() => {
            verifySignature('Ed25519', LEADER, commit.signingBytes(defined(commit.signatures[0])), VALUE);
        }).toThrow();

        const naming = commitOf([ALPHA, GAMMA], [leaderSignature(['alpha', 'beta'])]);
        expect(() => naming.signingBytes(defined(naming.signatures[0]))).toThrow(
            "The signature of the commit '80556c12545e408a7e3ae2dc1e67fd678775d8fc92458d9b6a5b5c20de005476' by 'leader' covers a signature of its change set by 'beta', which the commit does not hold here!",
        );

        // One naming none is commitSignature/v1: every signature of the change set, in the order the commit holds them.
        const v1 = commitOf([ALPHA, GAMMA], [leaderSignature()]);
        const input = new TextDecoder().decode(v1.signingBytes(defined(v1.signatures[0])));
        expect(input).toBe(
            INPUT.replace('commitSignature/v2', 'commitSignature/v1').replace('"changeSetSignatures":["alpha","gamma"],', ''),
        );
    });

    it('refuses changeSetSignatures that are no array of texts, name an empty key or one twice, or belong to a checkpoint, in the words of WWCP_POI3', () => {
        const refusal = (changeSetSignatures: unknown, what = 'A signature of a commit', ofACheckpoint = false): string => {
            try {
                parseRoleSignature({ ...leaderSignature(), changeSetSignatures } as never, what, ofACheckpoint);
            } catch (e) {
                return e instanceof Error ? e.message : String(e);
            }
            return 'taken';
        };

        expect(refusal('x')).toBe('The changeSetSignatures of a signature of a commit must be a JSON array of texts!');
        expect(refusal(['alpha', 1])).toBe('The changeSetSignatures of a signature of a commit must be a JSON array of texts!');
        expect(refusal(['x', 'x'])).toBe("The changeSetSignatures of a signature of a commit must not name the key 'x' twice!");
        expect(refusal([' '])).toBe('The changeSetSignatures of a signature of a commit must not name an empty key!');
        expect(refusal([], 'A signature of a checkpoint', true)).toBe(
            "A signature of a checkpoint must not name the property 'changeSetSignatures'!",
        );
        expect(refusal(['alpha', 'gamma'])).toBe('taken');

        const read: RoleSignature = parseRoleSignature(leaderSignature(['alpha', 'gamma']), 'A signature of a commit');
        expect(read.changeSetSignatures).toEqual(['alpha', 'gamma']);
    });
});

describe('commitSignature/v2 in a history (5.4)', () => {
    // QA of epoch 2: its first commit after the genesis, its change set signed by its owners. The verifier of commit
    // signatures takes every one here, so that what counts is what the signatures name.
    const genesis = readJSON('published/QA-epoch-2-genesis.json') as JSONObject;
    const first = defined((commits('proofs/QA-epoch-2-commits-to-head.json') as JSONObject[])[0]);
    const held = ((first['changeSet'] as JSONObject)['signatures'] as JSONObject[]).map(signature => asText(signature['keyId']));
    const signature = defined((first['signatures'] as JSONObject[])[0]);
    const historyOf = (): History =>
        History.fromSnapshot(genesis, {
            ...following(anchor, RoamingNetwork.parse(genesis['roamingNetwork'])),
            unanchored: true,
            verifyCommit: () => undefined,
        });

    const naming = (keyIds: readonly string[]): JSONObject => {
        const commit = clone(first);
        commit['signatures'] = [{ ...clone(signature), changeSetSignatures: [...keyIds] }];
        return commit;
    };

    const refusal = (commit: JSONObject): string => {
        try {
            historyOf().append(commit);
        } catch (e) {
            return e instanceof Error ? e.message : String(e);
        }
        return 'taken';
    };

    it('takes a signature naming every signature of the change set, in any order', () => {
        expect(held.length).toBeGreaterThan(0);
        expect(refusal(naming(held))).toBe('taken');
        expect(refusal(naming([...held].reverse()))).toBe('taken');
    });

    it('refuses a signature naming signatures of the change set that do not suffice, or one the commit does not hold', () => {
        const id = asText(first['@id']);

        expect(refusal(naming([]))).toMatch(
            new RegExp(
                `^The signature of the commit '${id}' by roamingNetworkOperator .* covers signatures of its change set that do not suffice: `,
            ),
        );
        expect(refusal(naming(['unknown']))).toBe(
            `The signature of the commit '${id}' by '${asText(signature['keyId'])}' covers a signature of its change set by 'unknown', which the commit does not hold here!`,
        );
    });
});
