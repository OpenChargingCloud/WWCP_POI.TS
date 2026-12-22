import { createHash } from 'node:crypto';
import { expect, it } from 'vitest';
import { evidenceExample } from '../examples/long-term-evidence.ts';
import {
    canonicalJSONBytes,
    check,
    HistoricalTrustContext,
    VerificationBudget,
    verifyCheckpointEvidenceChain,
    type EvidenceChainPolicy,
    type VerifiedEvidenceChain,
    type JSONObject,
} from '../src/index.ts';
import { defined, generated } from './generated.ts';

const fixture = evidenceExample();
const { authority, targets, chain, observations, policy } = fixture;
const replay = (rules: EvidenceChainPolicy = policy): VerifiedEvidenceChain =>
    verifyCheckpointEvidenceChain(authority, targets, chain, observations, rules);

it('replays the entire witnessed renewal with a frozen evaluation instant', () => {
    const result = replay();
    expect(result.policyVersion).toBe('example-1');
    expect(result.evaluatedAt).toBe(authority.evaluatedAt);
    expect(result.checkpoints).toHaveLength(2);
    expect(result.records.map(r => [r.sequence, r.hashAlgorithm, r.protectedThrough])).toEqual([
        [0, 'sha384', defined(observations[1]).observedAt],
        [1, 'sha512', authority.evaluatedAt],
    ]);
    for (const decision of [...result.checkpoints, ...result.records]) expect(decision.holders).toHaveLength(2);
    expect(defined(result.records[0]).witnesses).toEqual(['WITNESS-1']);
    expect(defined(result.records[0]).signatures.map(s => s.publicKeyBytes)).toContain(2592);
    expect(replay()).toEqual(result);
});

it('refuses renewal at the exclusive deadline even when signed earlier', () => {
    const late = [
        defined(observations[0]),
        { ...defined(observations[1]), observedAt: defined(policy.hashes.sha384).renewBefore },
    ];
    expect(() => verifyCheckpointEvidenceChain(authority, targets, chain, late, policy)).toThrow(
        expect.objectContaining({ reasonCode: 'EVIDENCE_RENEWAL_OVERDUE', stage: 'record', index: 0 }),
    );
    expect(() => verifyCheckpointEvidenceChain(authority, targets, chain.slice(0, 1), observations.slice(0, 1), policy)).toThrow(
        expect.objectContaining({ reasonCode: 'EVIDENCE_RENEWAL_OVERDUE' }),
    );
});

it('enforces minimum key bytes on actual operator signatures before counting', () => {
    for (const algorithm of ['Ed25519', 'ES256', 'ML-DSA-65', 'ML-DSA-87'] as const) {
        const rule = defined(policy.signatures[algorithm]);
        const signatures = { ...policy.signatures, [algorithm]: { ...rule, minPublicKeyBytes: rule.minPublicKeyBytes + 1 } };
        expect(() => replay({ ...policy, signatures })).toThrow(
            expect.objectContaining({ reasonCode: 'EVIDENCE_KEY_TOO_SMALL' }),
        );
    }
    expect(() => replay({ ...policy, requiredWitnesses: 1 })).toThrow(
        expect.objectContaining({
            stage: 'checkpoint',
            reasonCode: 'WITNESS_QUORUM_NOT_REACHED',
        }),
    );
});

it('names the missing quorum, not the algorithm policy, where the quorum fails without the policy as well', () => {
    // The checkpoints carry no witness signature. Where the policy denies an RNO holder of them (Ed25519, ES256),
    // that quorum fails first; the ML-DSA keys sign only the records.
    const missed = {
        Ed25519: 'CHECKPOINT_QUORUM_NOT_REACHED',
        ES256: 'CHECKPOINT_QUORUM_NOT_REACHED',
        'ML-DSA-65': 'WITNESS_QUORUM_NOT_REACHED',
        'ML-DSA-87': 'WITNESS_QUORUM_NOT_REACHED',
    } as const;
    for (const [algorithm, reasonCode] of Object.entries(missed)) {
        const rule = defined(policy.signatures[algorithm as keyof typeof missed]);
        const signatures = { ...policy.signatures, [algorithm]: { ...rule, minPublicKeyBytes: rule.minPublicKeyBytes + 1 } };
        expect(() => replay({ ...policy, signatures, requiredWitnesses: 1 })).toThrow(
            expect.objectContaining({
                stage: 'checkpoint',
                index: 0,
                reasonCode,
            }),
        );
    }
});

it('refuses missing, reordered, future and mismatched observations', () => {
    for (const pins of [
        [],
        [...observations].reverse(),
        [{ ...defined(observations[0]), observedAt: 0 }, defined(observations[1])],
        [defined(observations[0]), { ...defined(observations[1]), observedAt: authority.evaluatedAt + 1 }],
        [{ ...defined(observations[0]), observedAt: authority.evaluatedAt }, defined(observations[1])],
    ])
        expect(() => verifyCheckpointEvidenceChain(authority, targets, chain, pins, policy)).toThrow();
    expect(() => verifyCheckpointEvidenceChain(authority, targets, [...chain].reverse(), observations, policy)).toThrow(
        expect.objectContaining({ reasonCode: 'EVIDENCE_CHAIN_INVALID' }),
    );
    expect(() => verifyCheckpointEvidenceChain(authority, [...targets].reverse(), chain, observations, policy)).toThrow(
        expect.objectContaining({ reasonCode: 'CHECKPOINT_LINE_INVALID' }),
    );
});

it('rechecks earlier signatures even when the unsigned digest still links', () => {
    const record = structuredClone(defined(chain[0]).record);
    const sig = defined((record['signatures'] as JSONObject[])[0]);
    sig['value'] = 'AA==';
    const changed = [{ record, operator: defined(chain[0]).operator }, defined(chain[1])];
    expect(() => verifyCheckpointEvidenceChain(authority, targets, changed, observations, policy)).toThrow(
        expect.objectContaining({ reasonCode: 'EVIDENCE_OBSERVATION_INVALID' }),
    );
    // A trusted observation establishes existence, never the validity of the observed signatures.
    const fullRecordSHA512 = createHash('sha512').update(canonicalJSONBytes(record)).digest('hex');
    const pins = [{ ...defined(observations[0]), fullRecordSHA512 }, defined(observations[1])];
    expect(() => verifyCheckpointEvidenceChain(authority, targets, changed, pins, policy)).toThrow(
        expect.objectContaining({ stage: 'record', index: 0, reasonCode: 'CHECKPOINT_QUORUM_NOT_REACHED' }),
    );
});

it('rejects a freshly observed renewal with an incorrect predecessor digest', () => {
    const record = { ...defined(chain[1]).record, previousRecordDigest: 'a'.repeat(128) };
    const changed = [defined(chain[0]), { record, operator: defined(chain[1]).operator }];
    const fullRecordSHA512 = createHash('sha512').update(canonicalJSONBytes(record)).digest('hex');
    const pins = [defined(observations[0]), { ...defined(observations[1]), fullRecordSHA512 }];
    expect(() => verifyCheckpointEvidenceChain(authority, targets, changed, pins, policy)).toThrow(
        expect.objectContaining({ stage: 'record', index: 1, reasonCode: 'EVIDENCE_CHAIN_INVALID' }),
    );
});

it('replays local authority intervals and refuses a missing checkpoint authority', () => {
    const now = authority.evaluatedAt;
    const history = (from: number): HistoricalTrustContext =>
        HistoricalTrustContext.fromVerifiedAuthorities(authority, [{ context: authority, from, until: now + 1 }], now, () => now);
    expect(verifyCheckpointEvidenceChain(history(0), targets, chain, observations, policy)).toEqual(replay());
    expect(() => verifyCheckpointEvidenceChain(history(now), targets, chain, observations, policy)).toThrow(
        expect.objectContaining({ reasonCode: 'AUTHORITY_LINEAGE_INVALID' }),
    );
});

it('detects an authority gap or overlap even between two signature instants', () => {
    const now = authority.evaluatedAt;
    const split = Date.parse('2026-10-20T12:11:00Z');
    const run = (offset: number): VerifiedEvidenceChain => {
        const history = HistoricalTrustContext.fromVerifiedAuthorities(
            authority,
            [
                { context: authority, from: split + offset, until: now + 1 },
                { context: authority, from: 0, until: split },
            ],
            now,
            () => now,
        );
        return verifyCheckpointEvidenceChain(history, targets, chain, observations, policy);
    };
    expect(run(0)).toEqual(replay());
    for (const offset of [-1, 1])
        expect(() => run(offset)).toThrow(expect.objectContaining({ reasonCode: 'AUTHORITY_LINEAGE_INVALID' }));
});

it('requires valid policy intervals and explicit record algorithms', () => {
    for (const patch of [
        { version: '' },
        { requiredWitnesses: -1 },
        { recordAlgorithms: [] },
        { signatures: {} },
        { hashes: { sha256: { from: 1, until: 1, renewBefore: 2 } } },
        { revocations: [{ keyId: 'unknown', invalidFrom: NaN }] },
    ])
        expect(() => replay({ ...policy, ...patch })).toThrow(expect.objectContaining({ reasonCode: 'INVALID_POLICY' }));
    expect(() => replay({ ...policy, hashes: {} })).toThrow(
        expect.objectContaining({ reasonCode: 'EVIDENCE_ALGORITHM_INVALID' }),
    );
    const rule = defined(policy.signatures['ML-DSA-65']);
    const signedAt = Date.parse('2026-10-20T12:12:00Z');
    const change = (until: number, renewBefore: number): VerifiedEvidenceChain =>
        replay({ ...policy, signatures: { ...policy.signatures, 'ML-DSA-65': { ...rule, until, renewBefore } } });
    expect(() => change(signedAt, authority.evaluatedAt + 1)).toThrow(
        expect.objectContaining({ reasonCode: 'EVIDENCE_ALGORITHM_INVALID' }),
    );
    expect(() => change(signedAt + 1, defined(observations[1]).observedAt)).toThrow(
        expect.objectContaining({ reasonCode: 'EVIDENCE_RENEWAL_OVERDUE' }),
    );
});

it('applies local revocations at the exact record signing instant', () => {
    const sig = defined((defined(chain[1]).record['signatures'] as JSONObject[])[0]);
    const revoked = (offset: number): VerifiedEvidenceChain =>
        replay({
            ...policy,
            revocations: [
                {
                    keyId: sig['keyId'] as string,
                    invalidFrom: Date.parse(sig['signedAt'] as string) + offset,
                },
            ],
        });
    expect(revoked(1)).toEqual(replay());
    expect(() => revoked(0)).toThrow(
        expect.objectContaining({ stage: 'record', index: 1, reasonCode: 'CHECKPOINT_QUORUM_NOT_REACHED' }),
    );
});

it('propagates budget interruption across the complete chain', () => {
    for (const limits of [
        { maxHistoricalVersions: 1 },
        { maxCheckpoints: 1 },
        { maxSignatures: 1 },
        { maxSignatureVerifications: 0 },
    ]) {
        expect(check(() => new VerificationBudget({ limits }).run(() => replay()))).toMatchObject({
            ok: false,
            incomplete: true,
        });
    }
});

it('checks generated renewal windows against the independent observation time', () => {
    generated(below => {
        const offset = below(9) - 4;
        const observedAt = defined(policy.hashes.sha384).renewBefore + offset;
        const run = (): VerifiedEvidenceChain =>
            verifyCheckpointEvidenceChain(
                authority,
                targets,
                chain,
                [defined(observations[0]), { ...defined(observations[1]), observedAt }],
                policy,
            );
        if (offset >= 0) expect(() => run()).toThrow(expect.objectContaining({ reasonCode: 'EVIDENCE_RENEWAL_OVERDUE' }));
        else expect(defined(run().records[0]).protectedThrough).toBe(observedAt);
    }, 6);
});
