import { createHash, generateKeyPairSync } from 'node:crypto';
import { expect, test } from 'vitest';

import { defined, readJSON } from './helpers.ts';
import { anchor, genesis, revision1, revision2 } from './qa.ts';
import { canonicalJSON, canonicalJSONBytes } from '../src/json/canonical.ts';
import { parseJSON } from '../src/json/parse.ts';
import { without, type JSONObject, type JSONValue } from '../src/json/value.ts';
import { deterministicCbor } from '../src/encoding/cbor.ts';
import { CoseCurves, CoseKey, signWith, type RsaPrivateKey } from '@vanaheimr/cose';
import { POIPublicKey, KeyUsages } from '../src/keys.ts';
import { SIGNATURE_ALGORITHMS, signatureAlgorithm } from '../src/crypto/signature.ts';
import { toBase64, toHex } from '../src/encoding/text.ts';
import { entityETags, etagToJSON, etagToText, parseETag, sameETag } from '../src/etags.ts';
import type { HashAlgorithm } from '../src/crypto/hash.ts';
import { auditPath, merkleRootOfLeafHashes, rootFromAuditPath } from '../src/merkle.ts';
import { entityDigest, prunedTree, skeleton } from '../src/network/tree.ts';
import { RoamingNetwork } from '../src/network/roamingNetwork.ts';
import { KeyStatement } from '../src/proofs/keyStatement.ts';
import { TrustAnchor } from '../src/proofs/trustAnchor.ts';
import { EpochProfiles, epochAsWritten, parseEpoch } from '../src/history/epoch.ts';
import { Checkpoint, CheckpointProof } from '../src/history/checkpoint.ts';
import { Commit, COMMIT_CONTEXT } from '../src/history/commit.ts';
import { ChangeSet, changeSetIdentification, type ChangeSetSignature } from '../src/history/changeSet.ts';
import { applyChangeSet } from '../src/history/apply.ts';

const algorithms = ['sha256', 'sha384', 'sha512'] as const;
const published = (name: string): JSONObject => readJSON('published/QA-' + name + '.json') as JSONObject;
const first = published('revision1-commit');
const changes = first['changeSet'] as JSONObject;
const checkpoint = published('checkpoint-0');
const digest = (algorithm: HashAlgorithm, bytes: Uint8Array): Buffer => createHash(algorithm).update(bytes).digest();

// Independent iterative tree reduction. Carry an odd node to the next level unchanged.
function referenceRoot(algorithm: HashAlgorithm, hashes: Buffer[]): Buffer {
    if (!hashes.length) return digest(algorithm, Buffer.alloc(0));
    let level = hashes;
    while (level.length > 1) {
        const next: Buffer[] = [];
        for (let i = 0; i < level.length; i += 2) {
            const left = defined(level[i]);
            const right = level[i + 1];
            next.push(right === undefined ? left : digest(algorithm, Buffer.concat([Buffer.of(1), left, right])));
        }
        level = next;
    }
    return defined(level[0]);
}

test('reconstructs every audit path across empty, singleton, balanced and ragged trees', () => {
    for (const algorithm of algorithms) {
        for (const size of [0, 1, 2, 3, 5, 7, 8, 9, 15, 16, 17]) {
            const hashes = Array.from({ length: size }, (_, i) => digest(algorithm, Buffer.of(0, i)));
            const root = referenceRoot(algorithm, hashes);
            expect(toHex(merkleRootOfLeafHashes(algorithm, hashes))).toBe(root.toString('hex'));
            for (const [index, hash] of hashes.entries()) {
                const path = auditPath(algorithm, hashes, index);
                expect(toHex(rootFromAuditPath(algorithm, hash, index, size, path))).toBe(root.toString('hex'));
                expect(() => rootFromAuditPath(algorithm, hash, index, size, [...path, hash])).toThrow(
                    'The audit path is longer than the tree is deep!',
                );
                if (path.length)
                    expect(() => rootFromAuditPath(algorithm, hash, index, size, path.slice(1))).toThrow(
                        'The audit path is shorter than the tree is deep!',
                    );
                expect(() => rootFromAuditPath(algorithm, hash.subarray(1), index, size, path)).toThrow(
                    `A leaf hash must have ${hash.length} bytes!`,
                );
            }
            expect(() => auditPath(algorithm, hashes, size)).toThrow(
                `The index ${size} is not below the size ${size} of the tree!`,
            );
        }
    }
});

test('distinguishes omitted children, empty arrays and ordinary nested values in a skeleton', () => {
    for (const algorithm of algorithms) {
        const empty = { '@size': 0, '@merkleRoot': digest(algorithm, Buffer.alloc(0)).toString('hex') };
        const chargingStation = { '@id': 'station', energyMeters: [{ serialNumber: 'one' }] };
        expect(skeleton(chargingStation, 'chargingStation', algorithm)).toEqual(chargingStation);
        expect(skeleton({ ...chargingStation, EVSEs: [] }, 'chargingStation', algorithm)).toEqual({
            ...chargingStation,
            EVSEs: empty,
        });
        const complete = { chargingStationOperators: [] };
        expect(prunedTree({ chargingStationOperators: empty }, algorithm).root).toEqual(
            entityDigest(complete, 'roamingNetwork', algorithm),
        );
        const zeros = '00'.repeat(empty['@merkleRoot'].length / 2);
        expect(() => prunedTree({ chargingStationOperators: { ...empty, '@merkleRoot': zeros } }, algorithm)).toThrow(
            `An empty tree of the pruned child array $.chargingstationoperators has the root H(""), not ${zeros}!`,
        );
        expect(() => skeleton({ EVSEs: [null] }, 'chargingStation', algorithm)).toThrow(
            "The child array 'EVSEs' must be an array of entities!",
        );
    }
});

test('reconstructs a pruned network only from ordered consistent partial leaves', () => {
    const children = ['A', 'B', 'C'].map(id => ({ '@id': id, chargingPools: [] }));
    const nodes = children.map(child => entityDigest(child, 'chargingStationOperator', 'sha256'));
    const leaves = children.map((child, i) => ({
        '@index': i,
        '@entity': child,
        '@auditPath': auditPath('sha256', nodes, i).map(hash => toHex(hash)),
    }));
    const left = defined(leaves[0]);
    const right = defined(leaves[2]);
    const calculate = (entries: JSONValue[], size = 3): Uint8Array =>
        prunedTree({ chargingStationOperators: { '@size': size, '@leaves': entries } }, 'sha256').root;
    expect(calculate([left, right])).toEqual(entityDigest({ chargingStationOperators: children }, 'roamingNetwork', 'sha256'));
    const array = 'the partial child array $.chargingStationOperators';
    const ascending = `The leaves of ${array} must be in ascending order of their @index!`;
    for (const [entries, reason] of [
        [[], `The partial child array $.chargingStationOperators must give at least one leaf!`],
        [[right, left], ascending],
        [[left, left], ascending],
        [[left, { ...right, '@entity': { '@id': 'X' } }], `The leaves of ${array} lead to different roots!`],
        [[{ ...left, extra: true }], `A leaf of ${array} must be exactly {"@index", "@auditPath", "@entity"}!`],
        [[{ ...right, '@auditPath': [] }], 'The audit path is shorter than the tree is deep!'],
        [[{ ...right, '@index': 3 }], `The @index of a leaf of ${array} must be below its @size!`],
    ] as Array<[JSONValue[], string]>)
        expect(() => calculate(entries)).toThrow(reason);
    for (const size of [0, 1.5, Number.MAX_SAFE_INTEGER + 1])
        expect(() => calculate([left], size)).toThrow(`The @size of ${array} must be a whole number above 0!`);
});

test('binds ordered tree algorithms to version tags and checks optional change set roots', () => {
    const content = { ...revision1.content, treeHashAlgorithms: ['sha512', 'sha384', 'sha256'] };
    const network = RoamingNetwork.parse(content);
    const tags = network.eTags();
    expect(tags.slice(2).map(tag => tag.algorithm)).toEqual(content.treeHashAlgorithms);
    expect(network.matchesCommitETags([...tags.slice(0, 2), ...tags.slice(2).reverse()])).toBe(false);
    for (const [treeHashAlgorithms, reason] of [
        [[], "The 'treeHashAlgorithms' must name at least one hash algorithm!"],
        [['sha256', 'sha256'], "The 'treeHashAlgorithms' must not name a hash algorithm twice!"],
        [['sha1'], "Unknown tree hash algorithm 'sha1': sha256, sha384 or sha512!"],
    ] as Array<[JSONValue, string]>)
        expect(() => RoamingNetwork.parse({ ...content, treeHashAlgorithms })).toThrow(reason);

    // Changing the tag set changes the signed bytes. Check tag matching alone on this unsigned replay.
    const replay = (before: JSONValue, after: JSONValue): RoamingNetwork => {
        const raw = { ...without(changes, 'signatures'), beforeETags: before, afterETags: after };
        const parsed = ChangeSet.parse({ ...raw, '@id': changeSetIdentification(raw) });
        return applyChangeSet(genesis, parsed, { checkOwnership: false });
    };
    const before = genesis.eTags().map(tag => etagToJSON(tag));
    const after = revision1.eTags().map(tag => etagToJSON(tag));
    expect(replay(before, after).matchesCommitETags(revision1.eTags())).toBe(true);
    expect(() => replay([...before.slice(0, 2), ...after.slice(2)], after)).toThrow(/effectiveTree/);
    expect(() => replay(before, [...after.slice(0, 2), ...before.slice(2)])).toThrow(/effectiveTree/);
    expect(() => replay(before.slice(1), after)).toThrow(/json/);
});

test('rejects duplicate operator certificates and malformed key statement signatures', () => {
    const operator = revision2.content['operator'] as JSONObject;
    const certificates = operator['signingKeyCertificates'] as JSONObject[];
    const statement = operator['keyStatement'] as JSONObject;
    const signatures = statement['signatures'] as JSONObject[];
    expect(KeyStatement.parse(statement).signatures).toHaveLength(signatures.length);
    expect(() =>
        RoamingNetwork.parse({
            ...revision2.content,
            operator: { ...operator, signingKeyCertificates: [...certificates, defined(certificates[0])] },
        }),
    ).toThrow(/twice/);
    expect(() => KeyStatement.parse({ ...statement, signatures: [...signatures, defined(signatures[0])] })).toThrow(/once/);
    for (const field of ['algorithm', 'keyId', 'value'])
        for (const value of ['', 0, null])
            expect(() => KeyStatement.parse({ ...statement, signatures: [{ ...signatures[0], [field]: value }] })).toThrow(
                'Every signature of a key statement requires an algorithm, a key identification and a value!',
            );
    expect(() => KeyStatement.parse({ ...statement, signatures: [{ ...signatures[0], extra: true }] })).toThrow(
        "A signature of a key statement must not name the property 'extra'!",
    );
});

test('preserves holder groups and quorum across anchor QR, URL and JSON imports', () => {
    for (const other of [
        TrustAnchor.parse(anchor.toQRCode()),
        TrustAnchor.parse(anchor.toURL()),
        TrustAnchor.fromJSON(anchor.toJSON()),
    ]) {
        expect(other.holders).toEqual(anchor.holders);
        expect(other.minConsensus).toEqual(anchor.minConsensus);
        expect(other.id).toBe(anchor.id);
    }
    expect(() => TrustAnchor.create(anchor.id, anchor.urls, [anchor.keys, anchor.keys], 2)).toThrow(
        'A trust anchor names at least one identity key by its @id, 64 lowercase hexadecimal digits, each once, and every holder with at least one!',
    );
    expect(() => TrustAnchor.create(anchor.id, anchor.urls, anchor.keys, anchor.keys.length + 1)).toThrow(
        `The minConsensus ${anchor.keys.length + 1} of a trust anchor needs identity keys of as many holders, not of ${anchor.keys.length}!`,
    );
});

test('checks commit membership against the checkpoint hash width, size, leaf and independent path', () => {
    const cp = Checkpoint.parse(checkpoint);
    const raw = published('proof-revision-6');
    const leaf = raw['leaf'] as JSONObject;
    const proof = CheckpointProof.parse(raw);
    proof.verify(cp);
    expect(proof.eTags.map(tag => tag.format)).toEqual(['json', 'cbor', 'effectiveTree']);
    const check = (changed: JSONObject): void => {
        CheckpointProof.parse({ ...raw, ...changed }).verify(cp);
    };
    for (const commitId of ['A'.repeat(64), '0'.repeat(96), 'z'.repeat(64)])
        // Read as WWCP_POI3 reads it, a commit identification of another width or spelling leads to another root.
        expect(() => {
            check({ leaf: { ...leaf, commitId } });
        }).toThrow('The proof does not lead to the commits of the checkpoint!');
    expect(() => {
        check({ checkpointId: cp.id.toUpperCase() });
    }).toThrow(`The proof is for the checkpoint '${cp.id.toUpperCase()}', not for '${cp.id}'!`);
    expect(() => {
        check({ '@size': proof.size + 1 });
    }).toThrow(`The proof is for a tree of ${proof.size + 1} commits, the checkpoint names ${proof.size}!`);
    expect(() => {
        check({ '@index': proof.size });
    }).toThrow(`The index ${proof.size} of a proof must be below its size ${proof.size}!`);
    expect(() => {
        check({ leaf: { ...leaf, extra: true } });
    }).toThrow("The leaf of a proof of a commit must not name the property 'extra'!");
    for (const index of [0, 1, 2]) {
        const tags = proof.eTags.map((tag, i) => etagToJSON(i === index ? { ...tag, digest: new Uint8Array(32) } : tag));
        expect(() => {
            check({ leaf: { ...leaf, eTags: tags } });
        }).toThrow(/does not lead/);
    }
});

// Recompute identifiers independently so that a stale hash cannot explain a structural refusal.
function identify(content: JSONObject): JSONObject {
    const unsigned = without(content, '@id', 'signatures');
    return { ...unsigned, '@id': digest('sha256', canonicalJSONBytes(unsigned)).toString('hex') };
}

test('requires a nonempty checkpoint interval and coherent final and previous epoch links', () => {
    const raw = identify(checkpoint);
    expect(Checkpoint.parse(raw).id).toBe(checkpoint['@id']);
    const empty = { '@size': 0, '@merkleRoot': digest('sha256', Buffer.alloc(0)).toString('hex') };
    expect(() => Checkpoint.parse(identify({ ...raw, commits: empty }))).toThrow('A checkpoint has at least its own commit.');
    const next = published('epoch-2-genesis')['epoch'] as JSONObject;
    const final = identify({ ...raw, final: true, next: { epoch: 2, profiles: defined(next['profiles']) } });
    expect(Checkpoint.parse(final).next?.number).toBe(2);
    const finalWithNext = 'A final checkpoint is "final": true, with the next epoch as "next"!';
    for (const [bad, reason] of [
        [without(final, 'next'), finalWithNext],
        [without(final, 'final'), /^The checkpoint '[0-9a-f]{64}' names a next epoch without being final!$/u],
        [{ ...final, final: false }, finalWithNext],
        [
            { ...final, next: { ...next, epoch: 3 } },
            /^The final checkpoint '[0-9a-f]{64}' of the epoch 1 names the epoch 3, not the next one!$/u,
        ],
        [{ ...raw, sequence: 1 }, /^The checkpoint '[0-9a-f]{64}' of the sequence 1 names the checkpoint before it!$/u],
        [
            { ...raw, previousId: 'ab'.repeat(32) },
            /^The checkpoint '[0-9a-f]{64}' of the sequence 0 names no previous checkpoint!$/u,
        ],
    ] as const)
        expect(() => Checkpoint.parse(identify(bad))).toThrow(reason);
});

test('accepts supported epoch profiles and rejects unknown hashes, contexts and signature names', () => {
    const profiles = (published('epoch-2-genesis')['epoch'] as JSONObject)['profiles'] as JSONObject;
    for (const identificationHash of algorithms) {
        const profile = EpochProfiles.parse({ ...profiles, identificationHash, signatureAlgorithms: ['Ed25519'] });
        expect(profile.identificationHash).toBe(identificationHash);
        expect(profile.allowsSignatureAlgorithm('Ed25519')).toBe(true);
        expect(profile.allowsSignatureAlgorithm('ML-DSA-65')).toBe(false);
    }
    const contexts = /^The JSON-LD contexts of commits, checkpoints and price statements of an epoch must be /u;
    for (const [field, reason] of [
        [
            'canonicalization',
            "The canonicalization of an epoch must be 'styx-canonical-json-v1', the one this implementation calculates!",
        ],
        ['identificationHash', 'The identification hash of an epoch must be sha256, sha384 or sha512!'],
        ['commit', contexts],
        ['checkpoint', contexts],
        ['priceStatement', contexts],
        [
            '@context',
            "The JSON-LD context of the profiles of an epoch must be 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/epochProfiles/v1'!",
        ],
    ] as const)
        expect(() => EpochProfiles.parse({ ...profiles, [field]: 'unknown' })).toThrow(reason);
    const names = 'The signature algorithms of an epoch must be a JSON array of COSE names!';
    for (const [signatureAlgorithms, reason] of [
        ['Ed25519', names],
        [['unknown'], "'unknown' is no signature algorithm this implementation signs with!"],
        [['Ed25519', 42], names],
        [null, names],
    ] as Array<[JSONValue, string]>)
        expect(() => EpochProfiles.parse({ ...profiles, signatureAlgorithms })).toThrow(reason);
    expect(() => EpochProfiles.parse({ ...profiles, extra: true })).toThrow("Unknown profile 'extra' of an epoch!");
});

test('reads an epoch as WWCP_POI3 reads it: its number from 1 on, no other property', () => {
    const profiles = (published('epoch-2-genesis')['epoch'] as JSONObject)['profiles'] as JSONObject;
    const anEpoch = 'An epoch must be { epoch, profiles }, its number from 1 on!';
    for (const bad of [
        null,
        [],
        'epoch',
        {},
        { epoch: 0, profiles },
        { epoch: 1.5, profiles },
        { epoch: '2', profiles },
        { epoch: 0x1_0000_0000, profiles },
    ] as JSONValue[])
        expect(() => parseEpoch(bad)).toThrow(anEpoch);
    expect(() => parseEpoch({ '@context': 'other', epoch: 2, profiles })).toThrow(
        "The JSON-LD context of the epoch must be 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/epoch/v1'!",
    );
    expect(() => parseEpoch({ epoch: 2 })).toThrow('The profiles of an epoch must be a JSON object!');
    expect(() => parseEpoch({ epoch: 2, profiles, extra: true })).toThrow("An epoch must not name the property 'extra'!");
    expect(() => parseEpoch({ epoch: 0, extra: true }, 'The next epoch')).toThrow(
        "The next epoch must not name the property 'extra'!",
    );
    const read = parseEpoch({ epoch: 2, profiles, previous: {}, previousProfiles: {} });
    expect(read.number).toBe(2);
    expect(epochAsWritten(read)).toEqual({ epoch: 2, profiles: read.profiles.toJSON() });
});

test('rejects invalid genesis revisions and repeated or malformed commit parents', () => {
    const root = published('genesis')['commit'] as JSONObject;
    expect(Commit.parse(root).revision).toBe(0);
    expect(Commit.parse(first).parentIds).toEqual([root['@id']]);
    expect(() => Commit.parse(identify({ ...root, '@context': COMMIT_CONTEXT, revision: 1 }))).toThrow(/revision 0/);
    const id = defined(root['@id']);
    expect(() => Commit.parse({ ...first, parentIds: [id, id] })).toThrow('A commit must not name a parent twice.');
    const parents = 'A commit has one parent, or two for a merge!';
    const invalidParent = 'Invalid parent commit identification!';
    for (const [parentIds, reason] of [
        [[], parents],
        [[id, id, id], parents],
        [[null], invalidParent],
        [['F'.repeat(64)], invalidParent],
        [
            ['ab'.repeat(48)],
            `The commit '${defined(first['@id']) as string}' and its parents are not identified with the same hash, the one of their epoch!`,
        ],
    ] as Array<[JSONValue, string]>)
        expect(() => Commit.parse({ ...first, parentIds })).toThrow(reason);
    const genesis = `The commit '${defined(first['@id']) as string}' must have parents and a change set, or neither, as a genesis commit!`;
    expect(() => Commit.parse(without(first, 'parentIds'))).toThrow(genesis);
    expect(() => Commit.parse(without(first, 'changeSet'))).toThrow(genesis);
});

test('keeps canonical decimal scale, timestamp strings, UTF-16 key order and CBOR tag four', () => {
    const input = parseJSON('{"\\ue000":1.50,"\\ud800\\udc00":"2026-01-01T00:00:00Z"}');
    expect(canonicalJSON(input)).toBe('{"\\uD800\\uDC00":"2026-01-01T00:00:00Z","\\uE000":1.50}');
    for (const [source, expected] of [
        ['1', '01'],
        ['1.0', 'c482200a'],
        ['1.50', 'c482211896'],
        ['1e-2', 'c4822101'],
        ['-0.00', 'c4822100'],
        ['null', 'f6'],
        ['""', '60'],
    ] as const)
        expect(toHex(deterministicCbor(parseJSON(source)))).toBe(expected);
    expect(canonicalJSON(parseJSON('1e-28'))).toBe('0.' + '0'.repeat(27) + '1');
    const invalid = (position: number, what: string): string => `Invalid JSON at position ${position}: ${what}!`;
    for (const [text, reason] of [
        ['1e-29', "The number '1e-29' has more than 28 decimal places, which a decimal can not hold!"],
        [
            '79228162514264337593543950336.0',
            "The mantissa of the number '79228162514264337593543950336.0' is above 96 bits, which a decimal can not hold!",
        ],
        ['{"a":1,"\\u0061":2}', invalid(15, "the property 'a' is named twice")],
        ['/*x*/0', invalid(0, "unexpected '/'")],
        ['0 1', invalid(2, 'more than one JSON value')],
        ['[1,]', invalid(3, "unexpected ']'")],
        ['{"a":0,}', invalid(7, 'expected a property name')],
        ["{'x':0}", invalid(1, 'expected a property name')],
        ['{a:1}', invalid(1, 'expected a property name')],
        ['01', invalid(1, 'more than one JSON value')],
        ['0x10', invalid(1, 'more than one JSON value')],
        ['"\u0001"', invalid(1, 'a control character within a string')],
        ['+1', invalid(0, "unexpected '+'")],
        ['.1', invalid(0, "unexpected '.'")],
        ['1.', invalid(1, 'more than one JSON value')],
        ['1e', invalid(1, 'more than one JSON value')],
    ] as const)
        expect(() => parseJSON(text)).toThrow(reason);
});

test('keeps identifiers stable across standalone and embedded contexts and refuses substitutions', () => {
    const context = 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/';
    for (const [raw, reader, reason] of [
        [first, Commit, `The JSON-LD context of a commit must be '${context}commit/v3'!`],
        [changes, ChangeSet, `The JSON-LD context of a change set must be '${context}changeSet/v3'!`],
        [checkpoint, Checkpoint, `The JSON-LD context of a checkpoint must be '${context}checkpoint/v1'!`],
    ] as const) {
        expect(reader.parse(without(raw, '@context')).id).toBe(reader.parse(raw).id);
        expect(() => reader.parse({ ...raw, '@context': 'foreign' })).toThrow(reason);
        expect(() => reader.parse({ ...raw, '@context': null })).toThrow(reason);
    }
    expect(RoamingNetwork.parse(without(revision1.content, '@context')).matchesCommitETags(revision1.eTags())).toBe(true);
    expect(() => RoamingNetwork.parse({ ...revision1.content, '@context': 'foreign' })).toThrow(
        "The JSON-LD context of the roaming network 'QA' must be 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/v1'!",
    );
});

test('checks ETag encodings and widths independently of optional version metadata', () => {
    const tags = revision1.eTags();
    for (const encoding of ['hex', 'base64'] as const) {
        const values = tags.map(tag => etagToJSON(tag, encoding));
        expect(RoamingNetwork.parse({ ...revision1.content, eTags: values }).matchesCommitETags(tags)).toBe(true);
        expect(() => RoamingNetwork.parse({ ...revision1.content, eTags: [...values].reverse() })).toThrow(
            "The ETags of the roaming network 'QA' do not match its content: the effectiveTree ETag (sha256) differs!",
        );
        expect(() => RoamingNetwork.parse({ ...revision1.content, eTags: values.slice(1) })).toThrow(
            `The ETags of the roaming network 'QA' do not match its content: it lists ${values.length - 1}, not ${values.length}!`,
        );
    }
    for (const algorithm of algorithms) {
        const tag = revision1.effectiveTreeETag(algorithm);
        const hex = etagToJSON(tag);
        const base64 = etagToJSON(tag, 'base64');
        expect(sameETag(parseETag(base64), parseETag(hex, true))).toBe(true);
        expect(etagToText(tag)).toBe(['effectiveTree', algorithm, 'hex', toHex(tag.digest)].join(':'));
        expect(() => parseETag(base64, true)).toThrow(
            "An ETag of a change set, commit or checkpoint must be written in hex, not in 'base64'!",
        );
        for (const value of [toHex(tag.digest).slice(2), toHex(tag.digest).toUpperCase(), toHex(tag.digest) + '00'])
            expect(() => parseETag(['effectiveTree', algorithm, 'hex', value])).toThrow(
                `A ${algorithm} digest requires ${tag.digest.length * 2} lowercase hexadecimal digits.`,
            );
    }
});

test('checks canonical COSE names, thumbprints and signature bytes for every change set algorithm', () => {
    const change = ChangeSet.parse(changes);
    const curves = { ES256: CoseCurves.P256, ES384: CoseCurves.P384, ES512: CoseCurves.P521, EdDSA: CoseCurves.Ed25519 };
    expect(SIGNATURE_ALGORITHMS).toEqual([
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
    ]);
    const jwk = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ format: 'jwk' });
    const part = (text: string | undefined): Uint8Array => new Uint8Array(Buffer.from(defined(text), 'base64url'));
    const rsa: RsaPrivateKey = {
        n: part(jwk.n),
        e: part(jwk.e),
        d: part(jwk.d),
        p: part(jwk.p),
        q: part(jwk.q),
        dP: part(jwk.dp),
        dQ: part(jwk.dq),
        qInv: part(jwk.qi),
    };
    for (const name of SIGNATURE_ALGORITHMS) {
        const algorithm = signatureAlgorithm(name);
        const isRSA = algorithm.family === 'rsapss' || algorithm.family === 'rsapkcs1';
        const curve = algorithm.curve ?? (Object.hasOwn(curves, name) ? curves[name as keyof typeof curves] : null);
        const seed = isRSA ? rsa : new Uint8Array(curve?.orderSize ?? (algorithm.family === 'composite' ? 64 : 32)).fill(1);
        const privateKey = isRSA
            ? CoseKey.fromRsaPrivateKey(rsa)
            : seed instanceof Uint8Array && curve === null
              ? CoseKey.fromAkpSeed(algorithm, seed)
              : algorithm.family === 'eddsa'
                ? CoseKey.fromOkpPrivateKey(defined(curve), seed as Uint8Array)
                : CoseKey.fromPrivateScalar(defined(curve), seed as Uint8Array);
        const pub = privateKey.publicKey();
        const keyId = toHex(pub.thumbprint());
        const raw = { '@id': keyId, key: toBase64(pub.toBytes()) };
        const key = POIPublicKey.parse(raw);
        const empty: ChangeSetSignature = { algorithm: name, keyId, value: '' };
        const bytes = signWith(algorithm, curve, change.signingBytes(empty), seed);
        const value = toBase64(bytes);
        const verify = (fields: Partial<typeof empty>): void => {
            change.verifySignature({ ...empty, value, ...fields }, key);
        };
        verify({});
        expect(() => POIPublicKey.parse({ ...raw, '@id': '0'.repeat(64) })).toThrow(
            `The identification '${'0'.repeat(64)}' of a public key is not its thumbprint '${keyId}'!`,
        );
        expect(() => {
            verify({ keyId: '0'.repeat(64) });
        }).toThrow(/key ID/);
        expect(() => {
            verify({ algorithm: name.toLowerCase() });
        }).toThrow(/noncanonical/);
        for (const invalid of ['', value + ' '])
            expect(() => {
                verify({ value: invalid });
            }).toThrow('The signature value must be nonempty canonical standard Base64!');
        // One byte short, refused for its width (an RSA signature: invalid); as wide as it must be but all zero, invalid.
        if (isRSA)
            expect(() => {
                verify({ value: toBase64(bytes.subarray(1)) });
            }).toThrow('The signature is invalid!');
        else
            expect(() => {
                verify({ value: toBase64(bytes.subarray(1)) });
            }).toThrow(new RegExp(`^The signature is invalid: An? \\S+ signature .*must be ${bytes.length} bytes wide`, 'u'));
        expect(() => {
            verify({ value: toBase64(new Uint8Array(bytes.length)) });
        }).toThrow('The signature is invalid!');
    }
});

test('limits each explicit signing usage to that purpose and rejects unknown usage names', () => {
    const key = CoseKey.fromOkpPrivateKey(CoseCurves.Ed25519, new Uint8Array(32).fill(1)).publicKey();
    const raw = { '@id': toHex(key.thumbprint()), key: toBase64(key.toBytes()) };
    const unrestricted = POIPublicKey.parse(raw);
    for (const usage of Object.values(KeyUsages)) {
        const restricted = POIPublicKey.parse({ ...raw, usages: [usage] });
        expect(unrestricted.maySign(usage)).toBe(true);
        for (const other of Object.values(KeyUsages)) expect(restricted.maySign(other)).toBe(other === usage);
    }
    expect(() => POIPublicKey.parse({ ...raw, usages: ['unknown'] })).toThrow(
        `The usage 'unknown' of the public key '${raw['@id']}' is unknown: it is one of ${[...Object.values(KeyUsages)].sort().join(', ')}!`,
    );
});

test('checks optional standalone entity tags over embedded content only', () => {
    const prefix = 'https://open.charging.cloud/contexts/wwcp/';
    for (const kind of ['chargingStation', 'chargingPool', 'chargingStationOperator', 'energyMeter', 'EVSE']) {
        const context = prefix + kind;
        const embedded = { '@id': 'example', customData: { text: '1.50', nested: { eTags: ['kept'] } } };
        const tags = entityETags(embedded, context);
        expect(tags.map(tag => toHex(tag.digest))).toEqual([
            digest('sha256', canonicalJSONBytes(embedded)).toString('hex'),
            digest('sha256', deterministicCbor(embedded)).toString('hex'),
        ]);
        for (const encoding of ['hex', 'base64'] as const) {
            const eTags = tags.map(tag => etagToJSON(tag, encoding));
            const raw = { ...embedded, '@context': context, eTags };
            expect(entityETags(raw, context)).toEqual(tags);
            expect(entityETags(without(raw, '@context'), context)).toEqual(tags);
            expect(entityETags(without(raw, 'eTags'), context)).toEqual(tags);
            expect(() => entityETags(raw, prefix + 'other')).toThrow(
                `The JSON-LD context of a standalone POI entity must be '${prefix}other'!`,
            );
            expect(() => entityETags({ ...raw, customData: { text: '1.50' } }, context)).toThrow(
                'The ETags of the entity do not match its embedded content!',
            );
            expect(() => entityETags({ ...raw, eTags: null }, context)).toThrow('The ETags must be a JSON array!');
            for (const bad of [[], [...eTags].reverse(), eTags.slice(1), [...eTags, eTags[0] ?? null]])
                expect(() => entityETags({ ...raw, eTags: bad }, context)).toThrow(
                    'The ETags of the entity do not match its embedded content!',
                );
        }
    }
    expect(() => entityETags(null, prefix + 'chargingPool')).toThrow('Expected a standalone POI entity and its entity context!');
    expect(() => entityETags(revision1.content, prefix + 'roamingNetwork/v1')).toThrow(
        'Expected a standalone POI entity and its entity context!',
    );
});
