import { describe, expect, it } from 'vitest';

import { lifecycle } from './conformance.ts';
import { defined } from './helpers.ts';

import { hash } from '../src/crypto/hash.ts';
import { toHex } from '../src/encoding/text.ts';
import { canonicalJSON, canonicalJSONBytes } from '../src/json/canonical.ts';
import { parseJSON, parseJSONObject } from '../src/json/parse.ts';
import { clone, get, isObject, without, type JSONObject, type JSONValue } from '../src/json/value.ts';
import { PriceStatement, priceStatementsRoot } from '../src/proofs/priceStatement.ts';
import { StatusStatement, statusStatementsRoot } from '../src/proofs/statusStatement.ts';
import { redactArchiveSegment, verifyArchiveSegment, type ArchiveRedactionTarget } from '../src/verifier/archiveRedaction.ts';

const ERASED_AT = '2026-12-30T12:00:00.000Z';

describe('The archived statements of what is erased from an archive segment (SPECIFICATION.md 10.6)', () => {
    const vector = defined(lifecycle.archiveSegments.find(({ id }) => id === 'lifecycle-archive-unredacted-with-statements'));
    const original = parseJSONObject(vector.segment);
    const [first, second] = (vector.checkpoints ?? []).map(checkpoint => parseJSONObject(checkpoint));

    const E1: ArchiveRedactionTarget = { entityType: 'EVSE', entityId: 'DE*GEF*E1*1' };
    const S1: ArchiveRedactionTarget = { entityType: 'ChargingStation', entityId: 'DE*GEF*S1' };
    const S2: ArchiveRedactionTarget = { entityType: 'ChargingStation', entityId: 'DE*GEF*S2' };
    const POOL: ArchiveRedactionTarget = { entityType: 'ChargingPool', entityId: 'DE*GEF*P1' };

    const KINDS = {
        price: { batches: 'checkpointPriceStatements', statements: 'priceStatements' },
        status: { batches: 'checkpointStatusStatements', statements: 'statusStatements' },
    } as const;
    type Kind = keyof typeof KINDS;
    const both = ['price', 'status'] as const;

    const batchOf = (segment: JSONObject, kind: Kind): JSONObject => defined((segment[KINDS[kind].batches] as JSONObject[])[0]);
    const statementsOf = (segment: JSONObject, kind: Kind): JSONObject[] =>
        batchOf(segment, kind)[KINDS[kind].statements] as JSONObject[];

    /** The statement of the vector, said of another EVSE. No statement of an archive has its signature verified here. */
    const statementOf = (kind: Kind, entityId: string, more: JSONObject = {}): JSONObject => ({
        ...defined(statementsOf(original, kind)[0]),
        entityId,
        ...more,
    });
    const digestOf = (kind: Kind, json: JSONObject): string =>
        (kind === 'price' ? PriceStatement : StatusStatement).parse(json).digestHex();

    /** The first checkpoint of the vector, of the given statements of each kind. */
    const checkpointOf = (statements: Readonly<Record<Kind, readonly JSONObject[]>>): JSONObject => {
        const headOf = ({ root, size }: { root: Uint8Array; size: number }): JSONObject => ({
            '@merkleRoot': toHex(root),
            '@size': size,
        });
        const content: JSONObject = {
            ...without(without(defined(first), '@id'), 'signatures'),
            priceStatements: headOf(priceStatementsRoot(statements.price.map(json => PriceStatement.parse(json)))),
            statusStatements: headOf(statusStatementsRoot(statements.status.map(json => StatusStatement.parse(json)))),
        };
        return {
            ...content,
            '@id': toHex(hash('sha256', canonicalJSONBytes(content))),
            signatures: defined(defined(first)['signatures']),
        };
    };

    // Two EVSEs of the charging station S1, and one of S2: in the order of the tree.
    const EVSEs = ['DE*GEF*E1*1', 'DE*GEF*E1*3', 'DE*GEF*E2*1'];
    const three = {
        price: EVSEs.map(id => statementOf('price', id)),
        status: EVSEs.map(id => statementOf('status', id)),
    };
    const checkpoint = checkpointOf(three);
    const checkpointId = checkpoint['@id'] as string;

    /** The segment of the vector with the three statements of each kind, changed by `change`. */
    const segmentOf = (
        change: (statements: readonly JSONObject[], kind: Kind) => readonly JSONObject[] = list => list,
    ): JSONObject => ({
        ...clone(original),
        ...Object.fromEntries(
            both.map(kind => [
                KINDS[kind].batches,
                [{ checkpointId, [KINDS[kind].statements]: clone([...change(three[kind], kind)]) }],
            ]),
        ),
    });
    const redact = (segment: JSONObject, ...targets: readonly ArchiveRedactionTarget[]): JSONObject =>
        redactArchiveSegment(segment, targets, ERASED_AT);
    const verify = (segment: JSONObject, ...checkpoints: readonly JSONValue[]): ReturnType<typeof verifyArchiveSegment> =>
        verifyArchiveSegment(segment, checkpoints.length > 0 ? checkpoints : [checkpoint]);
    const erased = (kind: Kind, json: JSONObject, ...targets: readonly ArchiveRedactionTarget[]): JSONObject => ({
        digest: digestOf(kind, json),
        redacted: { erasedAt: ERASED_AT, entities: targets.map(({ entityType, entityId }) => ({ entityType, entityId })) },
    });

    it('leaves the digest of each at its place, and the root of its checkpoint proves the others', () => {
        for (const [target, below] of [
            [E1, [true, false, false]],
            [S1, [true, true, false]],
            [S2, [false, false, true]],
            [POOL, [true, true, true]],
        ] as const) {
            const redacted = redact(segmentOf(), target);

            for (const kind of both)
                expect(statementsOf(redacted, kind), `${kind} ${target.entityId}`).toEqual(
                    three[kind].map((json, index) => (below[index] === true ? erased(kind, json, target) : json)),
                );

            const verified = verify(redacted);
            expect(verified.priceCoverage).toMatchObject({ supplied: 1, integrityVerified: 1, missingCheckpointIds: [] });
            expect(verified.statusCoverage).toMatchObject({ supplied: 1, integrityVerified: 1, missingCheckpointIds: [] });
        }
    });

    it('leaves a batch as it is where nothing of it is erased, and what was erased before with its marker', () => {
        const backwards = segmentOf(list => [...list].reverse());
        const elsewhere = redact(backwards, { entityType: 'ChargingStation', entityId: 'DE*GEF*S7' });

        for (const kind of both) expect(statementsOf(elsewhere, kind)).toEqual(statementsOf(backwards, kind));

        // What was erased before keeps its marker, and is not erased again.
        const once = redactArchiveSegment(segmentOf(), [S1], ERASED_AT, ' Art. 17 ');
        const twice = redact(once, POOL);
        for (const kind of both) {
            const [one, two] = three[kind].map(json => erased(kind, json, S1));
            const because = (json: JSONObject | undefined): JSONObject => ({
                ...defined(json),
                redacted: { ...(defined(json)['redacted'] as JSONObject), reason: 'Art. 17' },
            });
            expect(statementsOf(twice, kind)).toEqual([because(one), because(two), erased(kind, defined(three[kind][2]), POOL)]);
        }
        expect(verify(twice).baseRedacted).toBe(true);
    });

    it('gives a batch in the order of the tree once one of its statements is erased, each once', () => {
        const segment = segmentOf(list => [...[...list].reverse(), defined(list[1])]);

        // Not erased, in any order and named twice, the root of its checkpoint is still of it.
        expect(verify(segment).priceCoverage.integrityVerified).toBe(1);

        const redacted = redact(segment, S2);
        for (const kind of both) {
            const [one, two, last] = three[kind];
            expect(statementsOf(redacted, kind)).toEqual([one, two, erased(kind, defined(last), S2)]);
        }
        expect(verify(redacted).statusCoverage.integrityVerified).toBe(1);
    });

    it('erases the statements of what was below the target in any version of the segment, or may have been', () => {
        const E7 = statementOf('status', 'DE*GEF*E7*1');
        const other = statementOf('status', 'DE*ABC*E1*1', { signer: 'DE*ABC' });
        const segmentWith = (...changes: readonly JSONObject[]): JSONObject => ({
            ...without(segmentOf(), 'checkpointPriceStatements'),
            checkpointStatusStatements: [{ checkpointId, statusStatements: [other, ...three.status, E7] }],
            commits: changes.map((change, index) => ({ '@id': String(index), changeSet: { changes: [change] } })),
        });
        const erasedOf = (segment: JSONObject, target: ArchiveRedactionTarget): boolean[] =>
            statementsOf(redact(segment, target), 'status').map(json => 'digest' in json);

        // Removed from the station by a commit: it was below it before.
        const removed = segmentWith({ kind: 'Remove', entityType: 'EVSE', entityId: 'DE*GEF*E2*1' });
        expect(erasedOf(removed, S2)).toEqual([false, false, false, true, true]);

        // Added to another station: known not to be below this one.
        const added = segmentWith({
            kind: 'Add',
            entityType: 'EVSE',
            entityId: 'DE*GEF*E7*1',
            parentEntityType: 'ChargingStation',
            parentEntityId: 'DE*GEF*S1',
            newValue: { '@id': 'DE*GEF*E7*1' },
        });
        expect(erasedOf(added, S2)).toEqual([false, false, false, true, false]);
        expect(erasedOf(added, S1)).toEqual([false, true, true, false, true]);

        // No version names the last one: it may have been below, but not below another operator than it names.
        expect(erasedOf(segmentWith(), S2)).toEqual([false, false, false, true, true]);
        expect(erasedOf(segmentWith(), { entityType: 'ChargingStationOperator', entityId: 'DE*ABC' })).toEqual([
            true,
            ...Array<boolean>(4).fill(false),
        ]);
    });

    it('erases a target named in another spelling from the base, the commits and the batches alike', () => {
        const segment = segmentOf();
        const spelled = redact(segment, { entityType: 'ChargingStation', entityId: 'DEGEFS1' });
        const base = spelled['base'] as JSONObject;

        expect(get(base, 'prunedRoamingNetwork')).toEqual(get(redact(segment, S1)['base'] as JSONObject, 'prunedRoamingNetwork'));
        expect(canonicalJSON(base)).not.toContain('DE*GEF*S1');
        expect(statementsOf(spelled, 'status').map(json => 'digest' in json)).toEqual([true, true, false]);
        expect(verify(spelled).baseRedacted).toBe(true);

        // An entity of another type is not meant by an identification its own type reads as the same.
        expect(redact(segment, { entityType: 'GridOperator', entityId: 'DEGEF' })['base']).toEqual(segment['base']);
    });

    it('names every target a commit touches, also what an added or removed entity holds', () => {
        const segment = segmentOf();
        const marker = get(
            defined((redact(segment, S2, { entityType: 'EVSE', entityId: 'DE*GEF*E2*1' }, S2)['commits'] as JSONObject[])[0]),
            'redacted',
        );

        expect(isObject(marker) && marker['entities']).toEqual([
            { entityType: 'ChargingStation', entityId: 'DE*GEF*S2' },
            { entityType: 'EVSE', entityId: 'DE*GEF*E2*1' },
        ]);
    });

    it('leaves the effective last changes of what is erased out of the base', () => {
        const lastChange = ({ entityType, entityId }: ArchiveRedactionTarget): JSONObject => ({
            entityType,
            entityId,
            lastChange: '2026-10-01T00:00:00.000Z',
        });
        const withLastChanges = (...of: readonly ArchiveRedactionTarget[]): JSONObject => {
            const segment = segmentOf();
            return { ...segment, base: { ...(segment['base'] as JSONObject), effectiveLastChanges: of.map(lastChange) } };
        };
        const left = (segment: JSONObject, target: ArchiveRedactionTarget): JSONValue | undefined => {
            const redacted = redact(segment, target);
            expect(verify(redacted).segmentNumber).toBe(1);
            return get(redacted['base'] as JSONObject, 'effectiveLastChanges');
        };

        expect(left(withLastChanges(S1, E1, S2), S1)).toEqual([lastChange(S2)]);
        expect(left(withLastChanges(S1, S2), E1)).toEqual([lastChange(S1), lastChange(S2)]);
        // None is left: the base names none, as one that never had any.
        expect(left(withLastChanges(S1, E1), POOL)).toBeUndefined();
        // Also of a base redacted already.
        expect(left(redact(withLastChanges(S1, S2), S2), S1)).toBeUndefined();
    });

    it('refuses an erased statement that is not written as one, or not where the checkpoint has it', () => {
        for (const kind of both) {
            const field = KINDS[kind].statements;
            const [one, two, last] = three[kind].map(json => defined(json));
            const gone = erased(kind, defined(one), E1);
            const marker = gone['redacted'] as JSONObject;
            const refusal = (...statements: readonly (JSONValue | undefined)[]): string => {
                const segment = segmentOf();
                batchOf(segment, kind)[field] = statements.map(statement => defined(statement));
                try {
                    verify(segment);
                    return '';
                } catch (e) {
                    return e instanceof Error ? e.message : String(e);
                }
            };
            const DIGEST = `The digest of an erased ${kind} statement must be 64 lowercase hexadecimal digits!`;
            const ROOT = `Archived ${field} root mismatch for checkpoint '${checkpointId}'!`;
            const TWICE = `The archived ${field} for checkpoint '${checkpointId}' name a statement twice!`;
            const digest = gone['digest'] as string;

            expect(refusal(gone, two, last)).toBe('');

            for (const given of [digest.toUpperCase(), digest.slice(1), digest + 'ab', '', 1, null])
                expect(refusal({ ...gone, digest: given }, two, last)).toBe(DIGEST);
            expect(refusal(without(gone, 'digest'), two, last)).toBe(DIGEST);
            expect(refusal({ ...gone, digest: 'a'.repeat(64) }, two, last)).toBe(ROOT);
            expect(refusal({ ...gone, entityId: 'DE*GEF*E1*1' }, two, last)).toBe(
                `An erased ${kind} statement must not name the property 'entityId'!`,
            );
            for (const redacted of ['x', null, []])
                expect(refusal({ ...gone, redacted }, two, last)).toBe(
                    `The redaction marker of an erased ${kind} statement must be a JSON object!`,
                );
            expect(refusal({ ...gone, redacted: { ...marker, by: 'x' } }, two, last)).toBe(
                "A statement redaction marker must not name the property 'by'!",
            );
            expect(refusal({ ...gone, redacted: { ...marker, entities: [] } }, two, last)).toBe(
                'Redaction entities must be a non-empty array!',
            );
            expect(refusal(two, last, gone)).toBe(ROOT);
            expect(refusal(gone, last, two)).toBe(
                `The archived ${field} for checkpoint '${checkpointId}' are not in the order of its tree!`,
            );
            expect(refusal(gone, gone, two, last)).toBe(TWICE);
            expect(refusal(gone, one, two, last)).toBe(TWICE);
            expect(refusal(gone, two)).toBe(ROOT);
            expect(refusal(gone, two, 'x')).toMatch(/must be a JSON object!$/u);
        }
    });

    it('refuses an erased statement no checkpoint given proves, and only reads another one', () => {
        for (const kind of both) {
            const other = KINDS[kind === 'price' ? 'status' : 'price'].batches;
            const alone = without(segmentOf(), other);
            const redacted = without(redact(segmentOf(), E1), other);

            // Only the second checkpoint is given, which proves the commit redacted neither.
            redacted['commits'] = defined(alone['commits']);
            redacted['base'] = defined(alone['base']);

            expect(verifyArchiveSegment(alone, [])[`${kind}Coverage`].missingCheckpointIds).toEqual([checkpointId]);
            expect(() => verifyArchiveSegment(redacted, [])).toThrow(
                `Every erased ${kind} statement in an archive segment must be proven by the root of its checkpoint!`,
            );
            expect(verify(redacted)[`${kind}Coverage`].integrityVerified).toBe(1);
        }
    });

    it('refuses to redact a segment whose batches can not be read', () => {
        const segment = segmentOf((list, kind) => [{ ...erased(kind, defined(list[0]), E1), digest: 'x' }, ...list.slice(1)]);

        expect(() => redact(segment, S2)).toThrow(
            'The digest of an erased price statement must be 64 lowercase hexadecimal digits!',
        );
        expect(() => redact({ ...segmentOf(), checkpointStatusStatements: {} }, S2)).toThrow('checkpointStatusStatements');
    });

    it('refuses a checkpoint given twice beside the segment, also one of a commit it does not hold', () => {
        const segment = parseJSON(vector.segment);
        const [one, two] = [defined(first), defined(second)];
        const content: JSONObject = { ...without(without(one, '@id'), 'signatures'), commitId: 'ab'.repeat(32) };
        const elsewhere: JSONObject = {
            ...content,
            '@id': toHex(hash('sha256', canonicalJSONBytes(content))),
            signatures: defined(one['signatures']),
        };
        const refusal = ({ '@id': id }: JSONObject): string => `The checkpoint '${id as string}' is given more than once!`;

        expect(verifyArchiveSegment(segment, [one, two, elsewhere]).verifiedCheckpointIds).toEqual([one['@id'], two['@id']]);
        expect(() => verifyArchiveSegment(segment, [one, two, one])).toThrow(refusal(one));
        expect(() => verifyArchiveSegment(segment, [elsewhere, one, two, elsewhere])).toThrow(refusal(elsewhere));
    });
});
