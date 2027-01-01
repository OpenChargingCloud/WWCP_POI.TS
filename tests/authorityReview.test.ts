import { readFileSync } from 'node:fs';
import { createHash, createPrivateKey, sign } from 'node:crypto';
import { canonicalJSONBytes, Checkpoint, clone } from '../src/index.ts';
import { expect, test } from 'vitest';
import {
    canonicalJSON,
    check,
    CheckpointEvidenceRecord,
    verifyCheckpointEvidenceRecord,
    EpochRecovery,
    initialTrustEpoch,
    KeyStatement,
    parseJSON,
    parseJSONObject,
    POIPublicKey,
    prettyJSON,
    TrustAnchor,
    TrustContext,
    TrustList,
    trustPolicyId,
    TrustTransition,
    VerifiedTrustTransition,
    verifyEpochRecovery,
    type EpochRecoveryPolicy,
    type JSONObject,
    type JSONValue,
    type VerifiedEpochRecovery,
} from '../src/index.ts';
import { exceedsIndentedSize } from '../src/json/canonical.ts';
import { recoveryInvariant } from '../src/verifier/epochRecovery.ts';
import { documentKeyAlgorithm } from '../src/verifier/documentKeys.ts';

test('maps each charging document curve and preserves the algorithm for keys without a curve', () => {
    expect([1, 2, 3, 6, 7, 8].map(id => documentKeyAlgorithm(id))).toEqual([
        'ECDSA-secp256r1',
        'ECDSA-secp384r1',
        'ECDSA-secp521r1',
        'EdDSA-Ed25519',
        'EdDSA-Ed448',
        'ECDSA-secp256k1',
    ]);
    expect(documentKeyAlgorithm(null, 'ML-DSA-65')).toBe('ML-DSA-65');
});

test('refuses unknown document curves without falling back to an algorithm name', () => {
    for (const curve of [0, 256, 999])
        expect(check(() => documentKeyAlgorithm(curve, 'ML-DSA-65'))).toMatchObject({ reasonCode: 'UNSUPPORTED_ALGORITHM' });
    expect(check(() => documentKeyAlgorithm(null))).toMatchObject({ reasonCode: 'UNSUPPORTED_ALGORITHM' });
});

const fixture = parseJSONObject(readFileSync(new URL('./vectors/trust-transitions.json', import.meta.url), 'utf8'));
const transition = fixture['policy'] as JSONObject;
const operator = fixture['operator'] as JSONObject;
const now = Date.parse(fixture['now'] as string);
const anchor = TrustAnchor.parse(fixture['anchor'] as string);
function basis(local: TrustAnchor): TrustContext {
    return TrustContext.create(local, KeyStatement.parse(operator['keyStatement']), {
        trustedIdentityKeyIds: local.keys,
        at: now,
    });
}

test('permits sequence zero and the last transition sequence with a lowercase predecessor', () => {
    expect(TrustTransition.parse(transition).sequence).toBe(0);
    expect(TrustTransition.parse({ ...transition, sequence: 31, previous: 'e'.repeat(64) }).sequence).toBe(31);
});

test('refuses unknown fields, invalid predecessors and out-of-range transition sequences', () => {
    const sequence = "The property 'sequence' must be a whole number from 0 to 31!";
    const predecessor = 'Invalid predecessor of a trust transition';
    const patches: Array<[JSONObject, string]> = [
        [{ unknown: true }, "A trust transition must not name the property 'unknown'!"],
        [{ sequence: -1 }, sequence],
        [{ sequence: 32, previous: 'a'.repeat(64) }, sequence],
        [{ sequence: 0, previous: 'a'.repeat(64) }, predecessor],
        [{ sequence: 1 }, predecessor],
        [{ sequence: 1, previous: 'A'.repeat(64) }, predecessor],
    ];
    for (const [patch, reason] of patches) expect(() => TrustTransition.parse({ ...transition, ...patch })).toThrow(reason);
});

test('measures the indented UTF-8 transition exactly at the two MiB limit', () => {
    const limit = 2 ** 21;
    const example = { ...transition, toOperator: { ...(transition['toOperator'] as JSONObject), note: 'ä⚡' } };
    const exact = {
        ...example,
        toOperator: { ...example.toOperator, note: 'ä⚡' + 'x'.repeat(limit - Buffer.byteLength(prettyJSON(example))) },
    };
    expect(Buffer.byteLength(prettyJSON(exact))).toBe(limit);
    expect(exceedsIndentedSize(exact, limit)).toBe(false);
    expect(TrustTransition.parse(exact).sequence).toBe(0);
    expect(TrustTransition.parse(canonicalJSON(exact)).sequence).toBe(0);
    const samples: JSONValue[] = [[], {}, { nested: [true, null, 'ä⚡', { quoted: '"\\' }] }];
    for (const sample of samples) {
        const length = Buffer.byteLength(prettyJSON(sample));
        expect(exceedsIndentedSize(sample, length)).toBe(false);
        expect(exceedsIndentedSize(sample, length - 1)).toBe(true);
    }
});

test('refuses oversized indented transitions even when compact input fits', () => {
    const example = { ...transition, toOperator: { ...(transition['toOperator'] as JSONObject), note: '' } };
    example.toOperator.note = 'x'.repeat(2 ** 21 - Buffer.byteLength(prettyJSON(example)) + 1);
    expect(Buffer.byteLength(canonicalJSON(example))).toBeLessThan(2 ** 21);
    for (const input of [example, canonicalJSON(example), prettyJSON(example)])
        expect(() => TrustTransition.parse(input)).toThrow(/excessive/);
    expect(() => TrustTransition.parse(JSON.stringify(canonicalJSON(transition)))).toThrow(
        'A trust transition must be a JSON object!',
    );
});

test('accepts both endpoints of a dual-quorum transition window', () => {
    const parsed = TrustTransition.parse(transition);
    for (const acceptedAt of [parsed.signedAt, parsed.validUntil])
        expect(
            VerifiedTrustTransition.verify(basis(anchor), operator, parsed, {
                acceptedAt,
                epoch: initialTrustEpoch(),
                sequence: 0,
            }).signedBy.old,
        ).toHaveLength(2);
});

test('rejects acceptance one millisecond outside either transition endpoint', () => {
    const parsed = TrustTransition.parse(transition);
    for (const acceptedAt of [parsed.signedAt - 1, parsed.validUntil + 1])
        expect(() =>
            VerifiedTrustTransition.verify(basis(anchor), operator, parsed, {
                acceptedAt,
                epoch: initialTrustEpoch(),
                sequence: 0,
            }),
        ).toThrow(/expired, out of order/);
});

test('detects a split of a previously pinned holder before counting transition signatures', () => {
    const target = TrustTransition.parse(transition).anchor;
    const local = TrustAnchor.create(
        anchor.id,
        [...anchor.urls],
        [[...(anchor.holders[0] ?? []), ...target.keys], [...(anchor.holders[1] ?? [])]],
        2,
    );
    const changed = TrustTransition.parse({ ...transition, fromPolicyId: trustPolicyId(local) });
    expect(() =>
        VerifiedTrustTransition.verify(basis(local), operator, changed, {
            acceptedAt: now,
            epoch: initialTrustEpoch(),
            sequence: 0,
        }),
    ).toThrow(/splits a previously known holder/);
});

function discovery(): JSONObject {
    const file = new URL('./vectors/poi-discovery.json', import.meta.url);
    const vectors = JSON.parse(readFileSync(file, 'utf8')) as { trustLists: { trustList: string }[] };
    const entry = vectors.trustLists[0];
    if (!entry) throw new Error('Missing discovery fixture');
    return parseJSONObject(entry.trustList);
}

test('accepts both publication clock error bounds and a two MiB trust list', () => {
    const list = discovery();
    const witness = (list['witnesses'] as JSONObject[])[0];
    if (!witness) throw new Error('Missing witness');
    for (const clockErrorMs of [0, 300000]) {
        witness['clockErrorMs'] = clockErrorMs;
        expect(TrustList.parse(list).witnesses[0]?.clockErrorMs).toBe(clockErrorMs);
    }
    const text = canonicalJSON(list);
    expect(TrustList.parse(text + ' '.repeat(2 ** 21 - Buffer.byteLength(text))).sequence).toBe(0);
});

test('rejects invalid publication clock errors, list size and unknown witness fields', () => {
    const list = discovery();
    const witness = (list['witnesses'] as JSONObject[])[0];
    if (!witness) throw new Error('Missing witness');
    const text = canonicalJSON(list);
    expect(() => TrustList.parse(text + ' '.repeat(2 ** 21 + 1 - Buffer.byteLength(text)))).toThrow(/size/);
    for (const clockErrorMs of [-1, 0.1, 300001])
        expect(() => TrustList.parse(JSON.stringify({ ...list, witnesses: [{ ...witness, clockErrorMs }] }))).toThrow(
            /clockErrorMs/,
        );
    expect(() => TrustList.parse({ ...list, witnesses: [{ ...witness, unknown: true }] })).toThrow(
        "A trust list witness entry must not name the property 'unknown'!",
    );
});

interface RecoveryFixture {
    oldAnchor: string;
    recovery: string;
    anchorCheckpoint: string;
    anchorVersion: string;
    recoveryVersion: string;
    witnesses: { witness: string; key: string; organization: string }[];
    oldIdentityKeys: string[];
}

const lifecycle = JSON.parse(readFileSync(new URL('./vectors/poi-lifecycle.json', import.meta.url), 'utf8')) as {
    epochRecoveries: RecoveryFixture[];
    evidenceRecords: { record: string; checkpoints: string[]; trustAnchor: string; at: string }[];
};
const source = lifecycle.epochRecoveries[0];
if (!source) throw new Error('Missing recovery fixture');
const oldAnchor = TrustAnchor.fromJSON(parseJSON(source.oldAnchor));
const recovery = EpochRecovery.parse(parseJSON(source.recovery));
const options = { anchorVersion: parseJSON(source.anchorVersion), recoveryVersion: parseJSON(source.recoveryVersion) };
const checkpoint = parseJSON(source.anchorCheckpoint);
const policy: EpochRecoveryPolicy = {
    at: recovery.signedAt,
    witnesses: source.witnesses.map(w => ({ ...w, key: POIPublicKey.parse(parseJSON(w.key)) })),
    oldIdentityKeys: source.oldIdentityKeys.map(key => POIPublicKey.parse(parseJSON(key))),
};
function replay(patch: Partial<EpochRecoveryPolicy> = {}): VerifiedEpochRecovery {
    return verifyEpochRecovery(oldAnchor, recovery, checkpoint, { ...policy, ...patch }, options);
}

test('returns a recovery proposal at both window endpoints without replacing the old anchor', () => {
    const before = trustPolicyId(oldAnchor);
    for (const at of [recovery.signedAt, recovery.validUntil]) {
        const verified = replay({ at });
        expect(verified.oldPolicyId).toBe(before);
        expect(verified.newPolicyId).not.toBe(before);
        expect(trustPolicyId(verified.proposedAnchor)).toBe(verified.newPolicyId);
        expect(trustPolicyId(oldAnchor)).toBe(before);
    }
});

test('refuses recovery before opening, after expiry or without an explicit evaluation time', () => {
    for (const at of [recovery.signedAt - 1, recovery.validUntil + 1])
        expect(() => replay({ at })).toThrow(/evaluation timestamp/);
    expect(check(() => replay({ at: undefined }))).toMatchObject({ reasonCode: 'INVALID_TIME' });
});

test('refuses non-integer recovery quorum thresholds instead of weakening policy', () => {
    for (const field of ['requiredSurvivingHolders', 'requiredAnchorWitnesses', 'requiredRecoveryWitnesses'])
        for (const invalid of [NaN, Infinity, 1.5, null])
            expect(check(() => replay({ [field]: invalid }))).toMatchObject({ reasonCode: 'INVALID_POLICY' });
});

test('preserves operator identity and metadata while rotating the permitted credentials', () => {
    const original = parseJSONObject((lifecycle.epochRecoveries[0] as RecoveryFixture).anchorVersion);
    const replacement = parseJSONObject((lifecycle.epochRecoveries[0] as RecoveryFixture).recoveryVersion);
    expect(canonicalJSON(recoveryInvariant(replacement))).toBe(canonicalJSON(recoveryInvariant(original)));
    for (const field of ['@id', 'created', 'name']) {
        const changed = { ...replacement, operator: { ...(replacement['operator'] as JSONObject), [field]: 'substituted' } };
        expect(canonicalJSON(recoveryInvariant(changed))).not.toBe(canonicalJSON(recoveryInvariant(original)));
    }
});

test('rejects invalid recovery windows and non-public or self-describing new anchors', () => {
    const raw = parseJSONObject((lifecycle.epochRecoveries[0] as RecoveryFixture).recovery);
    const newAnchor = raw['newAnchor'] as JSONObject;
    for (const urls of [['https://localhost/RNs/rn-life'], ['http://poi.example.org/RNs/rn-life']])
        expect(() => EpochRecovery.parse({ ...raw, newAnchor: { ...newAnchor, urls } })).toThrow(/https/i);
    expect(() => EpochRecovery.parse({ ...raw, newAnchor: { ...newAnchor, '@context': 'other' } })).toThrow(/@context/);
    expect(() => EpochRecovery.parse({ ...raw, validUntil: raw['signedAt'] as string })).toThrow(/window/);
    // The reason is read before the window, in the order of WWCP_POI3.
    expect(() => EpochRecovery.parse({ ...raw, reason: ' ', validUntil: raw['signedAt'] as string })).toThrow(
        'Epoch recovery reason must be a non-empty trimmed string!',
    );
    delete raw['signedAt'];
    // Without signedAt, WWCP_POI3 checks the new key statement now, before the window: whichever fails first refuses it.
    expect(() => EpochRecovery.parse(raw)).toThrow(/is not valid at|window/);
});

test('requires a valid new operator statement quorum even with an unchanged proposed anchor', () => {
    const raw = parseJSONObject((lifecycle.epochRecoveries[0] as RecoveryFixture).recovery);
    const op = raw['newOperator'] as JSONObject;
    const statement = op['keyStatement'] as JSONObject;
    statement['signatures'] = (statement['signatures'] as JSONObject[]).slice(0, 1);
    expect(() => EpochRecovery.parse(raw)).toThrow(/quorum|consensus|holder/i);
});

function changedTags(entry: JSONObject): JSONValue[] {
    const tags = structuredClone(entry['eTags'] as string[][]);
    const tag = tags[0];
    if (!tag) throw new Error('Missing fixture ETag');
    tag[3] = 'f'.repeat(64);
    return tags;
}

test('matches each pre-loss anchor reference field before counting witnesses', () => {
    const raw = parseJSONObject((lifecycle.epochRecoveries[0] as RecoveryFixture).recovery);
    const entry = raw['anchorCheckpoint'] as JSONObject;
    const changes: JSONObject[] = [
        { checkpointId: 'e'.repeat(64) },
        { commitId: 'e'.repeat(64) },
        { sequence: 1 },
        { revision: 2 },
        { eTags: changedTags(entry) },
    ];
    for (const patch of changes) {
        const parsed = EpochRecovery.parse({ ...raw, anchorCheckpoint: { ...entry, ...patch } });
        expect(() => verifyEpochRecovery(oldAnchor, parsed, checkpoint, policy, options)).toThrow(
            /does not match epoch recovery anchorCheckpoint/,
        );
    }
});

const archive = lifecycle.evidenceRecords[0];
if (!archive) throw new Error('Missing evidence fixture');
const record = parseJSONObject(archive.record);
const entries = record['checkpoints'] as JSONObject[];
const entry = entries[0];
if (!entry) throw new Error('Missing evidence entry');

// Independent SHA-512 tree for the power-of-two fixture sizes used below. Only the parser
// is under test here. Rebuilding the root does not authorize the changed record.
function withTree(items: JSONObject[]): JSONObject {
    let level: Buffer[] = items.map(item =>
        createHash('sha512')
            .update(Buffer.from([0]))
            .update(canonicalJSON(item))
            .digest(),
    );
    while (level.length > 1) {
        const parents: Buffer[] = [];
        for (let i = 0; i < level.length; i += 2) {
            const left = level[i],
                right = level[i + 1];
            if (!left || !right) throw new Error('Expected complete tree');
            parents.push(
                createHash('sha512')
                    .update(Buffer.from([1]))
                    .update(left)
                    .update(right)
                    .digest(),
            );
        }
        level = parents;
    }
    return {
        ...record,
        checkpoints: items,
        archiveTree: { '@size': items.length, '@merkleRoot': level[0]?.toString('hex') ?? '' },
    };
}

test('parses one and 1024 strictly ordered archive entries with independently computed roots', () => {
    for (const count of [1, 1024]) {
        const items = Array.from({ length: count }, (_, sequence) => ({
            ...entry,
            sequence,
            checkpointId: sequence.toString(16).padStart(64, '0'),
        }));
        expect(CheckpointEvidenceRecord.parse(withTree(items)).checkpoints).toHaveLength(count);
    }
});

test('rejects empty, excessive, unordered and duplicate archive sequences and an incorrect tree size', () => {
    for (const checkpoints of [[], Array.from({ length: 1025 }, () => entry)])
        expect(() => CheckpointEvidenceRecord.parse({ ...record, checkpoints })).toThrow(/1024/);
    for (const checkpoints of [[entry, entry], [...entries].reverse()])
        expect(() => CheckpointEvidenceRecord.parse({ ...record, checkpoints })).toThrow(/strictly ordered/);
    expect(() =>
        CheckpointEvidenceRecord.parse({ ...record, archiveTree: { ...(record['archiveTree'] as JSONObject), '@size': 1 } }),
    ).toThrow(/archiveTree/);
});

test('refuses archive entries naming a checkpoint twice when they are read, whatever their sequences', () => {
    const named = (...ids: string[]): JSONObject =>
        withTree(ids.map((id, sequence) => ({ ...entry, sequence, checkpointId: id.repeat(64) })));

    // Entries may be alike in everything else.
    expect(CheckpointEvidenceRecord.parse(named('a', 'b', 'c', 'd')).checkpoints).toHaveLength(4);

    for (const twice of [named('a', 'a'), named('a', 'b', 'c', 'a'), named('a', 'b', 'b', 'c')])
        expect(() => CheckpointEvidenceRecord.parse(twice)).toThrow(
            'Checkpoint evidence entries must name every checkpoint once!',
        );

    // Also where the verifier asks for another checkpoint alone.
    const [first, second] = entries;
    if (!first || !second) throw new Error('Missing evidence entries');
    const apart = withTree([first, second, { ...second, sequence: 7 }, { ...second, checkpointId: 'e'.repeat(64), sequence: 8 }]);
    const authority = TrustAnchor.fromJSON(parseJSON(archive.trustAnchor));
    const targets = archive.checkpoints.slice(0, 1).map(text => parseJSON(text));
    expect(() => verifyCheckpointEvidenceRecord(authority, apart, targets, { policy: { at: archive.at } })).toThrow(
        'Checkpoint evidence entries must name every checkpoint once!',
    );
});

test('rejects each substituted checkpoint field before relying on record signatures even after rebuilding the tree', () => {
    const authority = TrustAnchor.fromJSON(parseJSON(archive.trustAnchor));
    const targets = archive.checkpoints.slice(0, 1).map(text => parseJSON(text));
    expect(targets).toHaveLength(1);
    const changes: JSONObject[] = [
        { checkpointId: 'e'.repeat(64) },
        { commitId: 'e'.repeat(64) },
        { fullCheckpointDigest: 'a'.repeat(128) },
        { eTags: changedTags(entry) },
        { sequence: 2 },
    ];
    for (const patch of changes) {
        const parsed = CheckpointEvidenceRecord.parse(withTree([{ ...entry, ...patch }]));
        expect(
            check(() => verifyCheckpointEvidenceRecord(authority, parsed, targets, { policy: { at: archive.at } })),
        ).toMatchObject({ reasonCode: 'CHECKPOINT_INVALID' });
    }
});

test('allows an explicit ordered witness scope of 64 networks and four distinct public endpoints', () => {
    const list = discovery();
    const witness = (list['witnesses'] as JSONObject[])[0];
    if (!witness) throw new Error('Missing witness');
    const networks = Array.from({ length: 64 }, (_, n) => 'rn-' + String(n).padStart(2, '0'));
    const receiptEndpoints = Array.from({ length: 4 }, (_, n) => 'https://w.example/' + String(n));
    const parsed = TrustList.parse({
        ...list,
        sequence: Number.MAX_SAFE_INTEGER,
        previous: 'e'.repeat(64),
        witnesses: [{ ...witness, networks, receiptEndpoints }],
    });
    expect(parsed.witnesses[0]?.networks).toEqual(networks);
    expect(parsed.witnesses[0]?.receiptEndpoints).toEqual(receiptEndpoints);
});

test('rejects invalid witness scopes, key counts, lifetimes and duplicate or excessive endpoints', () => {
    const list = discovery();
    const witness = (list['witnesses'] as JSONObject[])[0];
    if (!witness) throw new Error('Missing witness');
    const malformed: [JSONObject, RegExp][] = [
        [{ networks: [] }, /networks/],
        [{ networks: ['*'] }, /networks/],
        [{ networks: ['z', 'a'] }, /networks/],
        [{ networks: Array.from({ length: 65 }, (_, i) => String(i)) }, /networks/],
        [{ checkpointKeys: Array.from({ length: 9 }, () => null) }, /1 to 8/],
        [{ publicationKeys: [] }, /1 to 8/],
        [{ organization: '' }, /organization/],
        [{ notAfter: witness['notBefore'] as string }, /notAfter/],
        [{ receiptEndpoints: [false] }, /receiptEndpoints/],
        [{ receiptEndpoints: [] }, /receiptEndpoints/],
        [{ receiptEndpoints: ['https://w.example/a', 'https://w.example/a'] }, /receiptEndpoints/],
        [{ receiptEndpoints: Array.from({ length: 5 }, (_, i) => 'https://w.example/' + String(i)) }, /receiptEndpoints/],
    ];
    for (const [patch, problem] of malformed)
        expect(() => TrustList.parse({ ...list, witnesses: [{ ...witness, ...patch }] })).toThrow(problem);
});

test('refuses discovery sequence, curator, collection and lifetime violations before signature verification', () => {
    const list = discovery();
    const issuer = list['issuer'] as JSONObject;
    const malformed: [JSONObject, RegExp][] = [
        [{ sequence: -1 }, /sequence/],
        [{ sequence: 1 }, /previous/],
        [{ previous: 'e'.repeat(64) }, /previous/],
        [{ sequence: 1, previous: 'A'.repeat(64) }, /previous/],
        [{ validUntil: list['signedAt'] as string }, /validUntil/],
        [{ issuer: { ...issuer, minConsensus: 2 } }, /minConsensus/],
        [{ issuer: { ...issuer, url: 1 } }, /HTTPS/],
        [{ issuer: { ...issuer, identityKeys: Array.from({ length: 33 }, () => null) } }, /1 to 32/],
        [{ networks: Array.from({ length: 257 }, () => null) }, /256/],
        [{ witnesses: Array.from({ length: 257 }, () => null) }, /256/],
        [{ signatures: Array.from({ length: 33 }, () => null) }, /32/],
    ];
    for (const [patch, problem] of malformed) expect(() => TrustList.parse({ ...list, ...patch })).toThrow(problem);
});

test('bounds jurisdiction lists and rejects non-public or credential-bearing discovery addresses', () => {
    const list = discovery();
    const network = (list['networks'] as JSONObject[])[0];
    if (!network) throw new Error('Missing network');
    const codes = Array.from({ length: 64 }, (_, n) => 'A' + String.fromCharCode(65 + Math.floor(n / 26), 65 + (n % 26)));
    const parse = (jurisdictions: string[]): TrustList => TrustList.parse({ ...list, networks: [{ ...network, jurisdictions }] });
    expect(parse(codes).networks[0]?.jurisdictions).toEqual(codes);
    for (const invalid of [[], [...codes, 'ZZZ'], ['DE'], ['deu'], ['DEU', 'DEU'], ['FRA', 'DEU']])
        expect(() => parse(invalid)).toThrow(/Jurisdictions/);
    for (const host of [
        'demo.local',
        'demo.localhost',
        '127.0.0.1',
        '[::1]',
        'local',
        'user@poi.example.org',
        'poi.example.org/#id',
    ])
        expect(() => TrustList.parse({ ...list, issuer: { ...(list['issuer'] as JSONObject), url: 'https://' + host } })).toThrow(
            /HTTPS/,
        );
});

test('takes the keys of a discovery list only as POI writes them, and its addresses as they are written', () => {
    const list = discovery();
    const issuer = list['issuer'] as JSONObject;
    const parse = (patch: JSONObject): TrustList => TrustList.parse({ ...list, issuer: { ...issuer, ...patch } });
    const [key, ...others] = issuer['identityKeys'] as JSONObject[];
    if (!key) throw new Error('Missing issuer key');
    const written = {
        ...key,
        notBefore: '2026-01-01T00:00:00.000Z',
        notAfter: '2036-01-01T00:00:00.000Z',
        holder: 'A',
    };
    expect(parse({ identityKeys: [{ ...written }, ...others] }).issuer.identityKeys[0]?.holder).toBe('A');
    expect(() => parse({ identityKeys: [{ ...written, comment: 'x' }, ...others] })).toThrow(
        'A key in a trust list is not in canonical POI written form!',
    );
    for (const url of ['https://poi.example.org/list?a=b', 'HTTPS://POI.example.org.:8443', 'https://xn--mnchen-3ya.example/'])
        expect(parse({ url }).issuer.url).toBe(new URL(url).href);
    for (const url of [
        'https://poi.example.org/list#',
        'https:/poi.example.org/list',
        'https:///poi.example.org/list',
        'https:\\\\poi.example.org\\list',
        'https://poi.example.org\\list',
        'https://poi.exa\tmple.org/list',
        'https://poi.ex%61mple.org/list',
        'https://poi..example.org/list',
        'https://poi.example.org\u0000',
        'h\nttps://poi.example.org/list',
        'https://localhost./',
        'https://poi.localhost./',
        'https://poi.local.:8443/',
        'https://poi./',
    ])
        expect(() => parse({ url }), JSON.stringify(url)).toThrow('Public HTTPS URL required!');
});

// Re-sign the existing two-holder Ed25519 test epoch. The transition signatures cover
// the complete changed checkpoint, so an invalid outer signature cannot mask the rule.
function fixtureSignature(seed: number, bytes: Uint8Array): string {
    const key = createPrivateKey({
        format: 'der',
        type: 'pkcs8',
        key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32, seed)]),
    });
    return sign(null, bytes, key).toString('base64');
}

const closingTime = Date.parse('2026-11-01T00:11:00.000Z');
const activation = Date.parse('2026-11-01T00:15:45.000Z');

function handoff(
    firstAt: number,
    transitionAt = activation,
    changePolicy = false,
    changeTag = false,
    alter: (raw: JSONObject, first: JSONObject) => void = () => undefined,
): VerifiedTrustTransition {
    const raw = clone(fixture['epoch'] as JSONObject);
    raw['signedAt'] = new Date(transitionAt).toISOString();
    if (changePolicy)
        raw['toAnchor'] = TrustAnchor.create(
            anchor.id,
            ['https://new.poi.example/RNs/CHARGY-POI-DEMO'],
            anchor.holders,
            anchor.minConsensus,
        ).toQRCode();
    const change = raw['epochChange'] as JSONObject;
    const first = change['firstCheckpoint'] as JSONObject;
    first['createdAt'] = new Date(firstAt).toISOString();
    if (changeTag) {
        const previous = first['previous'] as JSONObject;
        previous['eTags'] = changedTags(previous);
    }
    alter(raw, first);
    const signatures = first['signatures'] as JSONObject[];
    delete first['signatures'];
    delete first['@id'];
    first['@id'] = createHash('sha256').update(canonicalJSONBytes(first)).digest('hex');
    first['signatures'] = signatures.map(s => ({ ...s, signedAt: first['createdAt'] as string }));
    const parsed = Checkpoint.parse(first);
    first['signatures'] = parsed.signatures.map((s, i) => ({
        ...s.json,
        value: fixtureSignature(i === 0 ? 42 : 44, parsed.signingBytes(s)),
    }));
    const unsigned = TrustTransition.parse(raw);
    raw['signatures'] = (raw['signatures'] as JSONObject[]).map((s, i) => ({
        ...s,
        value: fixtureSignature(
            i % 2 === 0 ? 41 : 43,
            unsigned.signingBytes(s['side'] as string, 'Ed25519', s['keyId'] as string),
        ),
    }));
    return VerifiedTrustTransition.verify(basis(anchor), operator, TrustTransition.parse(raw), {
        acceptedAt: now,
        epoch: initialTrustEpoch(),
        sequence: 0,
    });
}

test('accepts both endpoints of the first checkpoint interval and simultaneous policy activation', () => {
    for (const instant of [closingTime, activation]) expect(handoff(instant).epoch.startedAt).toBe(instant);
    expect(handoff(activation, activation, true).context.anchor.urls).toEqual(['https://new.poi.example/RNs/CHARGY-POI-DEMO']);
});

test('rejects re-signed epoch handoffs one millisecond beyond the three ordering bounds', () => {
    expect(() => handoff(closingTime, closingTime - 1)).toThrow(/final checkpoint postdates/);
    expect(() => handoff(closingTime - 1)).toThrow(/Invalid epoch/);
    expect(() => handoff(activation + 1)).toThrow(/Invalid epoch/);
    expect(() => handoff(activation - 1, activation, true)).toThrow(/combined policy/);
});

test('rejects a re-signed first checkpoint with a substituted previous ETag', () => {
    expect(() => handoff(activation, activation, false, true)).toThrow(/exact deterministic genesis/);
});

// D102 of WWCPPOIConformanceTests: both quorums sign the transition, and the operator the checkpoint of the other network.
test('rejects a re-signed first checkpoint naming another roaming network', () => {
    const naming =
        (roamingNetworkId: string) =>
        (_: JSONObject, first: JSONObject): void => {
            expect(first['roamingNetworkId']).toBe(anchor.id);
            first['roamingNetworkId'] = roamingNetworkId;
        };
    expect(handoff(activation, activation, false, false, naming(anchor.id)).epoch.startedAt).toBe(activation);
    for (const other of ['QA', anchor.id.toLowerCase()])
        expect(() => handoff(activation, activation, false, false, naming(other)), other).toThrow(
            'The next epoch must start from the exact deterministic genesis and final checkpoint',
        );
});

test('takes a transition without checkpoints, and refuses checkpoints that are no array', () => {
    const giving =
        (checkpoints?: JSONValue) =>
        (raw: JSONObject): void => {
            delete raw['epochChange'];
            delete raw['checkpoints'];
            if (checkpoints !== undefined) raw['checkpoints'] = checkpoints;
        };
    for (const none of [undefined, []])
        expect(handoff(activation, activation, true, false, giving(none)).epoch).toEqual(initialTrustEpoch());
    for (const other of [null, {}, '', false])
        expect(() => handoff(activation, activation, true, false, giving(other)), JSON.stringify(other)).toThrow(
            'Transition checkpoints must be a JSON array!',
        );
});
