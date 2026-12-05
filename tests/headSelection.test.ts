import { describe, expect, it } from 'vitest';

import { histories, historyDocument } from './conformance.ts';
import { Commit, History, isCanonicalCommitOrder, POIError, selectCanonicalHead } from '../src/index.ts';


describe('selectCanonicalHead: unit and structural validation', () => {

    it('returns the root commit as head when no descendant commits are given', () => {

        const rootSnapshot = historyDocument('history-quorum-head', 'genesis');
        const history      = History.fromSnapshot(rootSnapshot, { unanchored: true, verifyCommit: () => undefined });
        const result       = selectCanonicalHead({ root: history.root, at: '2026-10-18T08:15:00.000Z' });

        expect(result).toEqual({
            headCommitId:               history.root.commit.id,
            headRevision:               0,
            headQuorumAnchoredRevision: null,
            tips: [
                {
                    commitId:               history.root.commit.id,
                    revision:               0,
                    quorumAnchoredRevision: null,
                },
            ],
        });

    });

    it('deduplicates repeated commits idempotently', () => {

        const vector  = histories.headSelections.find(v => v.id === 'head-selection-attested-quorum-beats-higher-revision');
        if (vector === undefined)
            throw new Error('Missing vector head-selection-attested-quorum-beats-higher-revision');

        const root    = historyDocument(vector.history, vector.root);
        const commits = vector.commits.map(name => historyDocument(vector.history, name));
        const attDoc  = historyDocument(vector.history, vector.attestations);

        const actual  = selectCanonicalHead({
            root,
            commits:      [ ...commits, ...commits ],
            attestations: Array.isArray(attDoc) ? attDoc : [],
            at:           vector.at,
        });

        expect(actual).toEqual(vector.result);

    });

    it('refuses a commit whose parent is not yet in the DAG', () => {

        const root    = historyDocument('history-quorum-head', 'genesis');
        const orphan  = historyDocument('history-quorum-head', 'branch-a-2');

        expect(() => selectCanonicalHead({
            root,
            commits: [ orphan ],
            at:      '2026-10-18T08:15:00.000Z',
        })).toThrow(POIError);

    });

    it('orders commits by revision descending, then commit @id ascending in isCanonicalCommitOrder', () => {

        const c1 = Commit.parse(historyDocument('history-quorum-head', 'commit-1'));
        const a2 = Commit.parse(historyDocument('history-quorum-head', 'branch-a-2'));
        const b2 = Commit.parse(historyDocument('history-quorum-head', 'branch-b-2'));

        expect(isCanonicalCommitOrder(a2, c1)).toBe(true);
        expect(isCanonicalCommitOrder(c1, a2)).toBe(false);
        expect(isCanonicalCommitOrder(a2, b2)).toBe(a2.id < b2.id);
        expect(isCanonicalCommitOrder(b2, a2)).toBe(b2.id < a2.id);

    });

});
