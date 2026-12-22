import { expect, test } from 'vitest';
import {
    compactObservedVersions,
    compareObservedVersions,
    compareSourceHeads,
    emptyObservedVersions,
    restoreObservedVersions,
    type SourceHeads,
    type VersionObservation,
} from '../src/index.ts';

function station(position: number, tag = position): VersionObservation {
    return {
        kind: 'station',
        chain: 'network',
        epoch: '',
        position,
        digest: tag.toString(16).padStart(64, '0'),
        original: 'signed original',
    };
}

function price(position: number, tag = position): VersionObservation {
    return {
        ...station(position, tag),
        kind: 'price',
        chain: 'EVSE',
        ...(position === 0 ? {} : { previous: station(position - 1).digest }),
    };
}

function answer(source: string, revision: number, ...prices: VersionObservation[]): SourceHeads {
    return { source, station: station(revision), prices };
}

test('round trips a compact index beyond 4096 points and still rejects old forks and rollbacks', () => {
    const points = Array.from({ length: 4097 }, (_, index) => station(index));
    const state = compareObservedVersions(emptyObservedVersions(5000), points, 'current', 1).state;
    const archive = compactObservedVersions(state, 'QA');
    expect(archive.originals.size).toBe(1);
    expect(archive.manifest).not.toContain('signed original');
    let reads = 0;
    const restored = restoreObservedVersions(archive.manifest, 'QA', archive.sha256, id => {
        reads++;
        return archive.originals.get(id);
    });
    expect(reads).toBe(1);
    expect(restored).toEqual(state);
    expect(compactObservedVersions(restored, 'QA').sha256).toBe(archive.sha256);
    expect(compareObservedVersions(restored, [station(4097)], 'current', 2).status).toBe('advanced');
    expect(compareObservedVersions(restored, [station(4095)], 'current', 2).issues[0]?.code).toBe('rollback');
    expect(compareObservedVersions(restored, [station(1, 23)], 'historical', 2).issues[0]?.code).toBe('fork');
});

test('refuses substituted manifests, wrong scopes, missing originals and corrupt originals', () => {
    const state = compareObservedVersions(emptyObservedVersions(), [station(1)], 'current', 1).state;
    const { manifest, sha256 } = compactObservedVersions(state, 'QA');
    expect(() => restoreObservedVersions(manifest + ' ', 'QA', sha256, () => undefined)).toThrow(/checksum/);
    expect(() => restoreObservedVersions(manifest, 'QB', sha256, () => undefined)).toThrow(/scope/);
    for (const bad of [undefined, 'fake'])
        expect(() => restoreObservedVersions(manifest, 'QA', sha256, () => bad)).toThrow(/original/);
    expect(() => compactObservedVersions({ ...state, points: [] }, 'QA')).toThrow(/head/);
    expect(() => compactObservedVersions(state, '')).toThrow(/scope/);
    expect(() => emptyObservedVersions(65_537)).toThrow(/capacity/);
    expect(() => compareObservedVersions({ ...state, points: [station(1), station(1)] }, [], 'current', 2)).toThrow(/Duplicate/);
});

test('keeps unresolved conflicts, rejected gaps, transitions and closed epochs across reload', () => {
    const closed = { ...station(0), kind: 'checkpoint' as const, final: true, rootDigest: station(2).digest };
    const accepted = compareObservedVersions(emptyObservedVersions(), [station(0), price(0), closed], 'current', 1);
    const rejected = compareObservedVersions(
        accepted.state,
        [{ ...station(0, 3), original: 'conflict' }, price(2)],
        'current',
        2,
    );
    const state = {
        ...rejected.state,
        transitions: [
            {
                id: 'transition',
                sequence: 0,
                fromPolicyId: 'old',
                toPolicyId: 'new',
                fromEpoch: 1,
                toEpoch: 2,
                original: 'transition input',
            },
        ],
    };
    const { manifest, sha256, originals } = compactObservedVersions(state, 'QA');
    const restored = restoreObservedVersions(manifest, 'QA', sha256, id => originals.get(id));
    expect(restored).toEqual(state);
    expect(compareObservedVersions(restored, [station(0)], 'current', 3).issues[0]?.code).toBe('known-fork');
    expect(compareObservedVersions(restored, [price(2)], 'current', 3).issues[0]?.code).toBe('continuity-missing');
    expect(compareObservedVersions(restored, [price(1), price(2)], 'current', 3).accepted).toBe(true);
    const next = { ...station(1), kind: 'checkpoint' as const, previous: closed.digest };
    expect(compareObservedVersions(restored, [next], 'current', 3).issues[0]?.code).toBe('epoch-transition');
    expect(compareObservedVersions(restored, [{ ...next, chain: 'elsewhere' }], 'current', 3).accepted).toBe(true);
});

test('requires complete matching heads and uses supplied authenticated predecessors', () => {
    const initial = compareSourceHeads(emptyObservedVersions(), [answer('a', 1, price(0)), answer('b', 1, price(0))], 1);
    const later = { ...answer('c', 3, price(2)), predecessors: [price(1)] };
    const seen = compareSourceHeads(initial.state, [answer('b', 2), later, answer('d', 3, price(2))], 2);
    expect(seen.status).toBe('agreed');
    expect(seen.supporting).toEqual(['c', 'd']);
    expect(compareSourceHeads(seen.state, [answer('a', 1), answer('b', 1)], 3).status).toBe('rejected');
    const split = compareSourceHeads(initial.state, [answer('a', 2, price(1)), answer('b', 3, price(0))], 2, 1);
    expect(split.status).toBe('divergent');
    expect(split.state.heads).toEqual(initial.state.heads);
});

test('quarantines authenticated forks even against two agreeing sources or with missing prices', () => {
    const a = answer('a', 1, price(1)),
        b = answer('b', 1, price(1));
    for (const c of [{ source: 'c', station: station(1, 3) }, answer('c', 1, price(1, 4))]) {
        for (const order of [
            [a, b, c],
            [c, a, b],
        ]) {
            const result = compareSourceHeads(emptyObservedVersions(), order, 1);
            expect(result.status).toBe('rejected');
            expect(result.state.heads).toEqual({});
            expect(result.state.conflicts[0]?.code).toBe('fork');
            expect(compareSourceHeads(result.state, [a, b], 2).status).toBe('rejected');
        }
    }
});

test('refuses duplicate voters, invalid thresholds and unrelated predecessors', () => {
    const empty = emptyObservedVersions();
    const a = answer('a', 1, price(1));
    expect(compareSourceHeads(empty, [a], 1).status).toBe('insufficient');
    expect(() => compareSourceHeads(empty, [a, a], 1)).toThrow(/Duplicate/);
    expect(() => compareSourceHeads(empty, [a], 1, 0)).toThrow(/minimum/);
    expect(() => compareSourceHeads(empty, [answer('a', 1, price(1), price(2))], 1)).toThrow(/head/);
    expect(() => compareSourceHeads(empty, [{ ...a, predecessors: [price(2)] }], 1)).toThrow(/predecessor/);
});
