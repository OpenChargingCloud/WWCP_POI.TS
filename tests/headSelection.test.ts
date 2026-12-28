import { describe, expect, it } from 'vitest';

import { histories, historyDocument } from './conformance.ts';
import {
    Commit,
    History,
    isCanonicalCommitOrder,
    isObject,
    POIError,
    selectCanonicalHead,
    type Checkpoint,
    type HeadSelectionResult,
    type JSONObject,
    type JSONValue,
} from '../src/index.ts';
import { hash } from '../src/crypto/hash.ts';
import { toHex } from '../src/encoding/text.ts';
import { commitsRoot } from '../src/history/checkpoint.ts';
import { canonicalJSONBytes } from '../src/json/canonical.ts';
import { without } from '../src/json/value.ts';

const AT = '2026-10-18T08:15:00.000Z';

/** A document of a history of the golden vectors, a JSON object. */
function documentOf(history: string, name: string): JSONObject {
    const json = historyDocument(history, name);
    if (!isObject(json)) throw new Error(`The document '${name}' is no JSON object`);
    return json;
}

const quorumHead = (name: string): JSONObject => documentOf('history-quorum-head', name);
const signaturesOf = (json: JSONObject): JSONObject[] => json['signatures'] as JSONObject[];

/** A commit or checkpoint with other signatures: its identification does not cover them. */
const signedBy = (json: JSONObject, signatures: readonly JSONValue[]): JSONObject => ({ ...json, signatures: [...signatures] });

/** The branches A and B of the history, B up to the higher revision: chosen as long as no quorum signed for A. */
const branches = ['commit-1', 'branch-a-2', 'branch-b-2', 'branch-b-3', 'branch-b-4'].map(quorumHead);

const select = (commits: readonly JSONValue[], checkpoints: readonly JSONValue[] = []): HeadSelectionResult =>
    selectCanonicalHead({ root: quorumHead('genesis'), commits, checkpoints, at: AT });

/** An epoch with the given number and the profiles of the second one of the golden vectors. */
const epochNumbered = (epoch: number): JSONObject => ({
    epoch,
    profiles: (documentOf('history-epochs', 'epoch-2-snapshot-previous')['epoch'] as JSONObject)['profiles'] as JSONObject,
});

/** An unsigned checkpoint of the given commit, its commits as given, identified by its content. */
function checkpointOf(
    commit: JSONObject,
    commits: readonly JSONObject[],
    previous?: JSONObject,
    more: JSONObject = {},
): JSONObject {
    const content: JSONObject = {
        ...without(quorumHead('checkpoint-branch-a-2'), '@id', 'signatures'),
        sequence: previous === undefined ? 0 : (previous['sequence'] as number) + 1,
        ...(previous === undefined ? {} : { previousId: previous['@id'] as string }),
        commitId: commit['@id'] as string,
        revision: commit['revision'] as number,
        eTags: commit['eTags'] as JSONValue[],
        commits: {
            '@merkleRoot': toHex(
                commitsRoot(
                    commits.map(item => Commit.parse(item)),
                    'sha256',
                ),
            ),
            '@size': commits.length,
        },
        ...more,
    };
    const context = 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/checkpoint/v1';
    return { '@id': toHex(hash('sha256', canonicalJSONBytes({ ...content, '@context': context }))), ...content };
}

describe('selectCanonicalHead: unit and structural validation', () => {
    it('returns the root commit as head when no descendant commits are given', () => {
        const rootSnapshot = historyDocument('history-quorum-head', 'genesis');
        const history = History.fromSnapshot(rootSnapshot, { unanchored: true, verifyCommit: () => undefined });
        const result = selectCanonicalHead({ root: history.root, at: '2026-10-18T08:15:00.000Z' });

        expect(result).toEqual({
            headCommitId: history.root.commit.id,
            headRevision: 0,
            headQuorumAnchoredRevision: null,
            tips: [
                {
                    commitId: history.root.commit.id,
                    revision: 0,
                    quorumAnchoredRevision: null,
                },
            ],
        });
    });

    it('deduplicates repeated commits idempotently', () => {
        const vector = histories.headSelections.find(v => v.id === 'head-selection-attested-quorum-beats-higher-revision');
        if (vector === undefined) throw new Error('Missing vector head-selection-attested-quorum-beats-higher-revision');

        const root = historyDocument(vector.history, vector.root);
        const commits = vector.commits.map(name => historyDocument(vector.history, name));
        const attDoc = historyDocument(vector.history, vector.attestations);

        const actual = selectCanonicalHead({
            root,
            commits: [...commits, ...commits],
            attestations: Array.isArray(attDoc) ? attDoc : [],
            at: vector.at,
        });

        expect(actual).toEqual(vector.result);
    });

    it('refuses a commit whose parent is not yet in the DAG', () => {
        const root = historyDocument('history-quorum-head', 'genesis');
        const orphan = historyDocument('history-quorum-head', 'branch-a-2');

        expect(() =>
            selectCanonicalHead({
                root,
                commits: [orphan],
                at: '2026-10-18T08:15:00.000Z',
            }),
        ).toThrow(POIError);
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

describe('selectCanonicalHead: commits and checkpoints given again', () => {
    const signed = quorumHead('branch-a-2-rno');

    it('counts the signatures of a commit given again for the quorum, as a history does', () => {
        expect(select(branches).headRevision).toBe(4);

        for (const [first, second] of [
            [signedBy(signed, []), signed],
            [signedBy(signed, signaturesOf(signed).slice(0, 1)), signedBy(signed, signaturesOf(signed).slice(1))],
            [signed, signedBy(signed, [])],
        ] as const) {
            const commits = [quorumHead('commit-1'), first, ...branches.slice(2), second];
            const chosen = select(commits);

            expect([chosen.headCommitId, chosen.headQuorumAnchoredRevision]).toEqual([signed['@id'], 2]);

            const history = History.fromSnapshot(quorumHead('genesis'), { unanchored: true, verifyCommit: () => undefined });
            history.appendAll(commits);
            expect(history.head.commit.id).toBe(chosen.headCommitId);
        }
    });

    it('does not count signatures of a commit given again that are invalid', () => {
        expect(select([...branches, quorumHead('branch-a-2-rno-forged')]).headRevision).toBe(4);
        // The forged ones keep the genuine ones of the same keys from nothing.
        expect(select([...branches, quorumHead('branch-a-2-rno-forged'), signed]).headRevision).toBe(2);
    });

    it('takes a root given again among its commits', () => {
        expect(select([quorumHead('genesis')['commit'] as JSONValue, ...branches]).headRevision).toBe(4);
    });

    it('refuses a commit given again signed in an algorithm its epoch does not accept', () => {
        const root = documentOf('history-epochs', 'epoch-3-snapshot');
        const commit = documentOf('history-epochs', 'epoch-3-commit-1');
        const other = signedBy(
            commit,
            signaturesOf(commit).map(signature => ({ ...signature, algorithm: 'Ed448' })),
        );

        expect(selectCanonicalHead({ root, commits: [commit, commit], at: AT }).headRevision).toBe(1);
        expect(() => selectCanonicalHead({ root, commits: [commit, other], at: AT })).toThrow(
            "The signature algorithm 'Ed448' of a signature of the commit",
        );
    });

    it('refuses a commit given again with a signature covering signatures of its change set that do not suffice', () => {
        const commit = quorumHead('commit-1-rno-v2-sufficing');
        const naming = signaturesOf(commit).map(signature => ({ ...signature, changeSetSignatures: [] }));

        expect(select([commit, commit]).headRevision).toBe(1);
        expect(() => select([commit, signedBy(commit, naming)])).toThrow(
            'covers signatures of its change set that do not suffice',
        );
    });

    it('counts the signatures of a checkpoint given again for the quorum', () => {
        const checkpoint = quorumHead('checkpoint-branch-a-2');
        const [alpha, beta] = signaturesOf(checkpoint).map(signature => signedBy(checkpoint, [signature]));
        if (alpha === undefined || beta === undefined) throw new Error('The checkpoint needs two signatures');

        expect(select(branches, [alpha]).headRevision).toBe(4);
        expect(select(branches, [alpha, alpha]).headRevision).toBe(4);
        expect(select(branches, [alpha, beta]).headRevision).toBe(2);
    });
});

describe('selectCanonicalHead: the line of the checkpoints (10.1)', () => {
    const [commit1, a2, b2, b3] = branches as [JSONObject, JSONObject, JSONObject, JSONObject];
    const genesis = quorumHead('genesis')['commit'] as JSONObject;
    const first = checkpointOf(a2, [genesis, commit1, a2]);

    it('takes checkpoints whose commits follow each other', () => {
        const before = checkpointOf(commit1, [genesis, commit1]);
        expect(select(branches, [before, checkpointOf(a2, [a2], before)]).headRevision).toBe(4);
    });

    it('refuses a checkpoint of a commit not given', () => {
        expect(select([commit1, a2], [first]).headRevision).toBe(2);
        expect(() => select([commit1], [first])).toThrow(
            `The commit '${a2['@id'] as string}' of the checkpoint is unknown here, or not of its revision and ETags!`,
        );
    });

    it('refuses a checkpoint whose commit does not follow the one of the checkpoint before', () => {
        const second = checkpointOf(b3, [b2, b3], first);
        expect(() => select(branches, [first, second])).toThrow(
            `The commit of the checkpoint '${second['@id'] as string}' does not follow the commit of the previous checkpoint!`,
        );
    });

    it('refuses the first checkpoint of an epoch naming another final checkpoint than its root, or signed in another algorithm', () => {
        const root = documentOf('history-epochs', 'epoch-2-snapshot-previous');
        const choose = (name: string): HeadSelectionResult =>
            selectCanonicalHead({ root, checkpoints: [documentOf('history-epochs', name)], at: AT });

        expect(choose('epoch-2-checkpoint-0').headRevision).toBe(0);
        expect(() => choose('epoch-2-checkpoint-0-previous-other-checkpoint')).toThrow(
            'of the epoch before, but this epoch starts from',
        );
        expect(() => choose('epoch-2-checkpoint-0-previous-other-etags')).toThrow(
            'with other ETags than this epoch starts from!',
        );

        const third = documentOf('history-epochs', 'epoch-3-snapshot');
        expect(() =>
            selectCanonicalHead({
                root: third,
                checkpoints: [documentOf('history-epochs', 'epoch-3-checkpoint-0-Ed448')],
                at: AT,
            }),
        ).toThrow('and the profiles of the epoch 2 are not known here!');
    });
});

describe('selectCanonicalHead: what does not belong to the history of its root', () => {
    const genesis = quorumHead('genesis');
    const root3 = documentOf('history-epochs', 'epoch-3-snapshot');
    const commit3 = documentOf('history-epochs', 'epoch-3-commit-1');

    it('refuses a root not leading to its commit, or of another epoch', () => {
        const other = quorumHead('root-commit-1-rno-v2-partial');
        const network = other['roamingNetwork'] as JSONValue;

        expect(() => selectCanonicalHead({ root: { ...genesis, roamingNetwork: network }, at: AT })).toThrow(
            'The roaming network of the root snapshot does not lead to the ETags of its commit!',
        );
        expect(() => selectCanonicalHead({ root: { ...root3, epoch: epochNumbered(2) }, at: AT })).toThrow(
            'does not match epoch 2!',
        );
    });

    it('refuses commits and checkpoints of another epoch, and a commit starting another history', () => {
        expect(() => select([commit3])).toThrow('does not match epoch 1!');
        expect(() => select(branches, [documentOf('history-epochs', 'epoch-3-checkpoint-0')])).toThrow('does not match epoch 1!');
        expect(() => select([documentOf('history-epochs', 'epoch-1-commit-1')])).toThrow(POIError);
        expect(() =>
            selectCanonicalHead({
                root: quorumHead('root-commit-1-rno-v2-partial'),
                commits: [genesis['commit'] as JSONValue],
                at: AT,
            }),
        ).toThrow('must have one parent, or two for a merge!');
    });

    it('refuses a checkpoint of other ETags, or not following the checkpoint before', () => {
        const [commit1, a2] = branches as [JSONObject, JSONObject];
        const commits = [genesis['commit'] as JSONObject, commit1];
        const first = checkpointOf(commit1, commits);

        expect(() => select(branches, [checkpointOf({ ...commit1, eTags: a2['eTags'] as JSONValue }, commits)])).toThrow(
            'does not match the revision or ETags of its commit',
        );
        expect(() => select(branches, [first, checkpointOf(a2, [a2])])).toThrow(
            `does not follow the previous checkpoint '${first['@id'] as string}'!`,
        );
    });
});

describe('What a history and the head selection refuse alike of the snapshot they start from (10.5, 11.3)', () => {
    const second = documentOf('history-epochs', 'epoch-2-snapshot-previous');
    const third = documentOf('history-epochs', 'epoch-3-snapshot');
    const link = (second['epoch'] as JSONObject)['previous'] as JSONObject;
    const profiles = (second['epoch'] as JSONObject)['profiles'] as JSONObject;
    const withEpoch = (root: JSONObject, more: JSONObject): JSONObject => ({
        ...root,
        epoch: { ...(root['epoch'] as JSONObject), ...more },
    });

    const starts = [
        (root: JSONObject): number => selectCanonicalHead({ root, at: AT }).headRevision,
        (root: JSONObject): number =>
            History.fromSnapshot(root, { unanchored: true, verifyCommit: () => undefined }).head.commit.revision,
    ];

    it('takes the epoch before where it is the one just before, and its profiles from the third epoch on', () => {
        for (const start of starts) {
            expect(start(second)).toBe(0);
            expect(start(withEpoch(third, { previousProfiles: profiles }))).toBe(0);
        }
    });

    it('takes the genesis of a later epoch naming no epoch, with the epoch and the profiles its genesis names', () => {
        for (const root of [second, third]) {
            const { epoch, ...bare } = root;
            const history = History.fromSnapshot(bare, { unanchored: true, verifyCommit: () => undefined });

            expect(history.epoch.number).toBe((epoch as JSONObject)['epoch']);
            expect(history.epoch.profiles.toJSON()).toEqual(
                History.fromSnapshot(root, { unanchored: true, verifyCommit: () => undefined }).epoch.profiles.toJSON(),
            );
            expect(selectCanonicalHead({ root: bare, at: AT }).headCommitId).toBe(history.root.commit.id);
        }
    });

    it('refuses a later commit of a later epoch naming no epoch: it names no profiles', () => {
        const history = History.fromSnapshot(third, { unanchored: true, verifyCommit: () => undefined });
        const { network, commit } = history.append(documentOf('history-epochs', 'epoch-3-commit-1'));
        const bare = { commit: commit.json, roamingNetwork: network.content };

        for (const start of starts) {
            expect(() => start({ ...bare, epoch: third['epoch'] as JSONValue })).not.toThrow();
            expect(() => start(bare)).toThrow('epoch 1!');
        }
    });

    it('refuses an epoch before that is not the one just before', () => {
        for (const start of starts) {
            for (const epoch of [2, 3])
                expect(() => start(withEpoch(second, { previous: { ...link, epoch } }))).toThrow(
                    `The epoch before the epoch 2 is not the epoch ${epoch}!`,
                );
            expect(() => start(withEpoch(third, { previous: link }))).toThrow('The epoch before the epoch 3 is not the epoch 1!');
        }
    });

    it('refuses the profiles of the first epoch, another property of the epoch before, and its ETags where they are others', () => {
        for (const start of starts) {
            expect(() => start(withEpoch(second, { previousProfiles: profiles }))).toThrow(
                'The epoch before the epoch 2 is the first one, of the default profiles: they are not given!',
            );
            expect(() => start(withEpoch(second, { previous: { ...link, comment: 'x' } }))).toThrow(
                "Invalid epoch of the snapshot: The epoch before must not name the property 'comment'!",
            );
            expect(() =>
                start(withEpoch(second, { previous: { ...link, eTags: quorumHead('commit-1')['eTags'] as JSONValue } })),
            ).toThrow('of the snapshot is not one of its epoch 2!');
        }
    });

    it('refuses effective last changes it can not read, and a commit signed in an algorithm the epoch does not accept', () => {
        for (const start of starts) {
            expect(() => start({ ...second, effectiveLastChanges: {} })).toThrow(
                'The effective last changes of a snapshot must be a JSON array!',
            );
            expect(() => start(documentOf('history-epochs', 'epoch-3-snapshot-Ed448'))).toThrow(
                /The signature algorithm 'Ed448' of a signature of the commit '[0-9a-f]+' is not one of the epoch 3, Ed25519!/,
            );
        }
    });
});

describe('History.takeCheckpoint: a checkpoint given again (10.2)', () => {
    const given = quorumHead('checkpoint-branch-a-2');
    const [alpha, beta] = signaturesOf(given) as [JSONObject, JSONObject];

    /** A history of the branches, its verifier verifying the checkpoint signatures of the given keys. */
    function historyOf(verifies: (keyId: string) => boolean = () => true): History {
        const history = History.fromSnapshot(quorumHead('genesis'), {
            unanchored: true,
            verifyCommit: () => undefined,
            verifyCheckpoint: checkpoint => checkpoint.signatures.filter(signature => verifies(signature.keyId)),
        });
        history.appendAll(branches);
        return history;
    }

    const keysOf = (checkpoint: Checkpoint | undefined): readonly string[] =>
        (checkpoint?.signatures ?? []).map(signature => signature.keyId);

    it('adds the signatures that verify to the checkpoint held, and chooses the head again', () => {
        const history = historyOf();

        history.takeCheckpoint(signedBy(given, [alpha]));
        expect(history.head.commit.revision).toBe(4);

        const taken = history.takeCheckpoint(signedBy(given, [beta]));
        expect(keysOf(taken)).toEqual([alpha['keyId'], beta['keyId']]);
        expect(history.checkpoints).toEqual([taken]);
        expect(history.head.commit.revision).toBe(2);

        // Once more, nothing new: the same one.
        expect(history.takeCheckpoint(given)).toBe(taken);
    });

    it('leaves out a signature that does not verify, and refuses nothing for it', () => {
        const history = historyOf(keyId => keyId === alpha['keyId']);
        const taken = history.takeCheckpoint(signedBy(given, [alpha]));

        expect(history.takeCheckpoint(given)).toBe(taken);
        expect(keysOf(history.checkpoints[0])).toEqual([alpha['keyId']]);
        expect(history.head.commit.revision).toBe(4);
    });

    it('lets its verifier see the signatures held as well, so that a quorum counts over all of them', () => {
        const seen: number[] = [];
        const history = History.fromSnapshot(quorumHead('genesis'), {
            unanchored: true,
            verifyCommit: () => undefined,
            verifyCheckpoint: checkpoint => {
                seen.push(checkpoint.signatures.length);
                return undefined;
            },
        });
        history.appendAll(branches);
        history.takeCheckpoint(signedBy(given, [alpha]));
        history.takeCheckpoint(signedBy(given, [beta, { ...beta, signedAt: '2026-10-18T08:00:01.000Z' }]));

        expect(seen).toEqual([1, 3]);
        // The first one of each key and role.
        expect(keysOf(history.checkpoints[0])).toEqual([alpha['keyId'], beta['keyId']]);
    });

    it('refuses new signatures without a verifier, or in an algorithm the epoch does not accept', () => {
        const history = History.fromSnapshot(quorumHead('genesis'), { unanchored: true, verifyCommit: () => undefined });
        history.appendAll(branches);
        const taken = history.takeCheckpoint(signedBy(given, []));

        expect(history.takeCheckpoint(signedBy(given, []))).toBe(taken);
        expect(() => history.takeCheckpoint(given)).toThrow('is signed, but there is no verifier of checkpoint signatures!');

        const epoch3 = History.fromSnapshot(documentOf('history-epochs', 'epoch-3-snapshot'), {
            unanchored: true,
            verifyCommit: () => undefined,
            verifyCheckpoint: () => undefined,
        });
        const checkpoint = documentOf('history-epochs', 'epoch-3-checkpoint-0');
        const held = epoch3.takeCheckpoint(signedBy(checkpoint, signaturesOf(checkpoint).slice(0, 1)));

        expect(() => epoch3.takeCheckpoint(documentOf('history-epochs', 'epoch-3-checkpoint-0-Ed448'))).toThrow(
            "The signature algorithm 'Ed448' of a signature of the checkpoint",
        );
        expect(epoch3.checkpoints).toEqual([held]);
    });
});

describe('A final checkpoint whose commit is not the head here (11.2)', () => {
    const [commit1, a2, b2] = branches as [JSONObject, JSONObject, JSONObject];
    const genesis = quorumHead('genesis')['commit'] as JSONObject;
    const closing: JSONObject = { final: true, next: epochNumbered(2) };
    const start = (name: string, history = 'history-quorum-head'): History =>
        History.fromSnapshot(documentOf(history, name), { unanchored: true, verifyCommit: () => undefined });

    /** The genesis of the next epoch as a server holding nothing else starts it. */
    function genesisAfter(final: JSONObject, commits: readonly JSONObject[]): string {
        const history = start('genesis');
        history.appendAll(commits);
        history.takeCheckpoint(final);
        return history.startNextEpoch().root.commit.id;
    }

    it('is taken where late commits follow it or are on a branch beside it, which stay behind in the ending epoch', () => {
        for (const [closed, late] of [
            [[commit1], [a2]],
            [
                [commit1, a2],
                [b2, branches[3]],
            ],
        ] as [JSONObject[], JSONObject[]][]) {
            const last = closed.at(-1);
            if (last === undefined) throw new Error('Nothing to close');
            const final = checkpointOf(last, [genesis, ...closed], undefined, closing);
            const history = start('genesis');

            history.appendAll([...closed, ...late]);
            expect(history.head.commit.id).not.toBe(last['@id']);
            history.takeCheckpoint(final);

            const next = history.startNextEpoch();

            expect(next.root.commit.id).toBe(genesisAfter(final, closed));
            for (const commit of late) {
                expect(history.versionOf(commit['@id'] as string)).toBeDefined();
                expect(next.versionOf(commit['@id'] as string)).toBeUndefined();
            }
            // The epoch is closed all the same.
            expect(() => history.append(branches[4] as JSONValue)).toThrow('is closed by its final checkpoint');
        }
    });

    it('is refused where its commit is unknown here', () => {
        const history = start('genesis');
        history.append(commit1);

        expect(() => history.takeCheckpoint(checkpointOf(a2, [genesis, commit1, a2], undefined, closing))).toThrow(
            'is unknown here',
        );
        expect(history.epochStatus).toBe('active');
    });

    it('leaves the key statements of the late commits behind as well', () => {
        const history = start('genesis', 'history-operator');
        const root = history.root.commit.json;

        history.append(documentOf('history-operator', 'urls-named'));
        history.append(documentOf('history-operator', 'gamma-joins'));
        expect(history.keyStatements()).toHaveLength(2);
        history.takeCheckpoint(checkpointOf(root, [root], undefined, { ...closing, roamingNetworkId: history.root.network.id }));

        expect(history.startNextEpoch().keyStatements()).toEqual(history.keyStatements().slice(0, 1));
    });
});
