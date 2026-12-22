import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { expect, it } from 'vitest';
import {
    auditPath,
    canonicalJSON,
    canonicalJSONBytes,
    check,
    leafHash,
    merkleRoot,
    parseJSON,
    parseJSONBytes,
    parseJSONObject,
    POIError,
    RoamingNetwork,
    rootFromAuditPath,
    VerificationBudget,
    verifyAbsenceProofAgainstETag,
    verifyCheckpointEvidenceChain,
    type HashAlgorithm,
    type JSONObject,
} from '../src/index.ts';
import { buildAbsenceProof } from '../src/verifier/absenceProof.ts';
import { evidenceExample } from '../examples/long-term-evidence.ts';
import { defined, generated } from './generated.ts';

// Independent level-by-level reduction with Node crypto. Promote unpaired nodes without duplicating them.
function referenceRoot(algorithm: HashAlgorithm, leaves: Uint8Array[]): Uint8Array {
    let level = leaves.map(leaf => createHash(algorithm).update(Uint8Array.of(0)).update(leaf).digest());
    while (level.length > 1) {
        const next: typeof level = [];
        for (let i = 0; i < level.length; i += 2) {
            const left = defined(level[i]);
            const right = level[i + 1];
            next.push(right ? createHash(algorithm).update(Uint8Array.of(1)).update(left).update(right).digest() : left);
        }
        level = next;
    }
    return Uint8Array.from(level[0] ?? createHash(algorithm).digest());
}

it('reconstructs independent Merkle roots from generated inclusion proofs', () => {
    generated(below => {
        const size = below(66);
        const leaves = Array.from({ length: size }, () => Uint8Array.from({ length: below(48) }, () => below(256)));
        for (const algorithm of ['sha256', 'sha384', 'sha512'] as const) {
            const expected = referenceRoot(algorithm, leaves);
            expect(merkleRoot(algorithm, leaves)).toEqual(expected);
            if (!size) continue;
            const index = below(size);
            const hashes = leaves.map(leaf => leafHash(algorithm, leaf));
            const path = auditPath(algorithm, hashes, index);
            const root = rootFromAuditPath(algorithm, defined(hashes[index]), index, size, path);
            expect(root).toEqual(expected);
        }
    });
});

it('rejects invalid indices and detects altered or incomplete Merkle paths', () => {
    generated(below => {
        const size = 2 + below(63);
        const index = below(size);
        const hashes = Array.from({ length: size }, (_, i) => leafHash('sha256', Uint8Array.of(i, below(256))));
        const path = auditPath('sha256', hashes, index);
        const recover = (p: Uint8Array[]): Uint8Array => rootFromAuditPath('sha256', defined(hashes[index]), index, size, p);
        const root = recover(path);
        for (const invalid of [-1, NaN, index + 0.5, size]) expect(() => auditPath('sha256', hashes, invalid)).toThrow(POIError);
        expect(() => recover(path.slice(1))).toThrow(POIError);
        expect(() => recover([...path, root])).toThrow(POIError);
        const changed = path.map(p => p.slice());
        const node = defined(changed[below(path.length)]);
        const bit = below(256);
        node[bit >> 3] = defined(node[bit >> 3]) ^ (1 << (bit % 8));
        expect(recover(changed)).not.toEqual(root);
        const budget = new VerificationBudget({ limits: { maxMerkleProofDepth: path.length - 1 } });
        expect(check(() => budget.run(() => recover(path)))).toMatchObject({ ok: false, incomplete: true });
    });
});

it('proves only missing IDs in generated sorted station sets', () => {
    const file = new URL('./vectors/poi-lifecycle.json', import.meta.url);
    const vectors = JSON.parse(readFileSync(file, 'utf8')) as { archiveSegments: { segment: string }[] };
    const segment = defined(vectors.archiveSegments[0]).segment;
    generated(below => {
        const base = parseJSONObject(segment)['base'] as JSONObject;
        const network = base['roamingNetwork'] as JSONObject;
        const cso = defined((network['chargingStationOperators'] as JSONObject[])[0]);
        const pool = defined((cso['chargingPools'] as JSONObject[])[0]);
        const station = defined((pool['chargingStations'] as JSONObject[])[1]);
        const evse = defined((station['EVSEs'] as JSONObject[])[0]);
        const size = below(14) + 2;
        const id = (n: number): string => 'DE*GEF*S' + String(n).padStart(3, '0');
        pool['chargingStations'] = Array.from({ length: size }, (_, i) => ({
            ...station,
            '@id': id(i * 2 + 2),
            EVSEs: [{ ...evse, '@id': 'DE*GEF*E' + String(i + 1) }],
        }));
        const net = RoamingNetwork.parse(network);
        const tag = net.effectiveTreeETag('sha256');
        const gap = below(size + 1);
        const query = {
            path: [
                { childArray: 'chargingStationOperators', id: 'DE*GEF' },
                { childArray: 'chargingPools', id: 'DE*GEF*P1' },
            ],
            childArray: 'chargingStations',
            targetIds: [id(gap * 2 + 1)],
        };
        const commit = { id: 'a'.repeat(64), revision: 0 };
        const proof = buildAbsenceProof(net, commit, query);
        const resolution = defined(verifyAbsenceProofAgainstETag('rn-life', tag, proof.json, query).resolutions[0]);
        expect(resolution.arraySize).toBe(size);
        expect(resolution.targetId).toBe(query.targetIds[0]);
        const present = { ...query, targetIds: [id(2 * (below(size) + 1))] };
        expect(() => buildAbsenceProof(net, commit, present)).toThrow(POIError);
        expect(() => verifyAbsenceProofAgainstETag('rn-life', tag, proof.json, present)).toThrow(POIError);
    }, 16);
});

it('round trips canonical JSON across key order, decimal scale and UTF-8 byte budgets', () => {
    generated(below => {
        const amount = String(below(99999)) + '.' + String(below(999)).padStart(3, '0') + '0';
        const text = JSON.stringify('ä⚡' + String.fromCodePoint(0x10000 + below(65536)));
        const input = parseJSON(`{"z":${text},"a":${amount}}`);
        const bytes = canonicalJSONBytes(input);
        expect(canonicalJSON(parseJSON(`{"a":${amount},"z":${text}}`))).toBe(canonicalJSON(input));
        expect(canonicalJSON(input)).toContain(amount);
        const budget = new VerificationBudget({ limits: { maxDocumentBytes: bytes.length } });
        expect(budget.run(() => canonicalJSONBytes(parseJSONBytes(bytes)))).toEqual(bytes);
        const short = new VerificationBudget({ limits: { maxDocumentBytes: bytes.length - 1 } });
        expect(check(() => short.run(() => parseJSONBytes(bytes)))).toMatchObject({
            reasonCode: 'DOCUMENT_TOO_LARGE',
            incomplete: true,
        });
    });
});

it('refuses malformed UTF-8 and duplicate JSON names with stable reasons', () => {
    generated(below => {
        const name = 'x' + String(below(1000));
        const invalid = Uint8Array.of(34, 128 + below(64), 34);
        expect(check(() => parseJSONBytes(invalid))).toMatchObject({ ok: false, reasonCode: 'INVALID_JSON' });
        expect(check(() => parseJSON(`{"${name}":0,"\\u0078${name.slice(1)}":1}`))).toMatchObject({
            ok: false,
            reasonCode: 'INVALID_JSON',
        });
    });
});

it('enforces generated nesting limits at the exact boundary', () => {
    generated(below => {
        const depth = 1 + below(48);
        const text = '['.repeat(depth) + '0' + ']'.repeat(depth);
        const allowed = new VerificationBudget({ limits: { maxNestingDepth: depth } });
        expect(allowed.run(() => canonicalJSON(parseJSON(text)))).toBe(text);
        const refused = new VerificationBudget({ limits: { maxNestingDepth: depth - 1 } });
        expect(check(() => refused.run(() => parseJSON(text)))).toMatchObject({
            reasonCode: 'NESTING_LIMIT_EXCEEDED',
            incomplete: true,
        });
    });
});

it('reparses accepted byte mutations to identical canonical bytes', () => {
    generated(below => {
        const input = new TextEncoder().encode('{"id":"ü⚡","items":[1.00,2,true,null]}');
        const offset = below(input.length);
        input[offset] = defined(input[offset]) ^ (1 << below(8));
        let parsed;
        try {
            parsed = parseJSONBytes(input);
        } catch (error) {
            expect(error).toBeInstanceOf(POIError);
            return;
        }
        const bytes = canonicalJSONBytes(parsed);
        expect(canonicalJSONBytes(parseJSONBytes(bytes))).toEqual(bytes);
    }, 128);
});

it('rejects generated single-field changes even with matching observation digests', () => {
    const { authority, targets, chain, observations, policy } = evidenceExample();
    generated(below => {
        const record = structuredClone(defined(chain[1]).record);
        record['targetEpoch'] = (record['targetEpoch'] as number) + 1 + below(10000);
        const fullRecordSHA512 = createHash('sha512').update(canonicalJSONBytes(record)).digest('hex');
        const pins = [defined(observations[0]), { ...defined(observations[1]), fullRecordSHA512 }];
        const changed = [defined(chain[0]), { ...defined(chain[1]), record }];
        expect(() => verifyCheckpointEvidenceChain(authority, targets, changed, pins, policy)).toThrow(
            expect.objectContaining({ stage: 'record', index: 1, reasonCode: 'CHECKPOINT_QUORUM_NOT_REACHED' }),
        );
    }, 5);
});
