import assert from 'node:assert/strict';
import test from 'node:test';
import { checkGenerated, loadAudit, render, validate } from './audit.mjs';

const original = loadAudit();

test('the checked-in matrix covers the declared trace vocabulary and renders deterministically', () => {
    const result = validate(original);
    assert.ok(result.stepCount > 0);
    assert.deepEqual(render(original, result), render(original, validate(original)));
    assert.throws(() => checkGenerated('matrix', 'new', 'old'), /stale/);
});

for (const [label, change, reason] of [
    ['duplicate requirement', data => data.requirements.push(data.requirements[0]), /duplicate requirement/],
    ['open requirement', data => (data.requirements[0].status = 'planned'), /open requirement/],
    ['missing row', data => data.matrix.shift(), /missing matrix/],
    ['orphan row', data => (data.matrix[0].id = 'REQ-UNKNOWN-001'), /orphan/],
    ['unknown threat', data => data.requirements[0].threats.push('THR-999'), /unknown threat/],
    ['missing method', data => (data.matrix[0].implementation.symbol = 'TrustContext.unknown'), /missing implementation/],
    ['unknown trace', data => data.matrix[0].steps.push('trust.unknown'), /unknown trace/],
    ['unknown reason', data => data.matrix[0].codes.push('UNKNOWN_REASON'), /unknown reason/],
    [
        'unmapped step',
        data => {
            for (const row of data.matrix) row.steps = [];
        },
        /Unmapped trace/,
    ],
    ['removed test', data => (data.matrix[0].positive.test = 'removed'), /missing or ambiguous test/],
    ['missing refusal', data => delete data.matrix[0].negative, /missing negative/],
]) {
    test('rejects ' + label, () => {
        const data = structuredClone(original);
        change(data);
        assert.throws(() => validate(data), reason);
    });
}

test('the report must contain each expected execution exactly once with a passing status', () => {
    const results = new Map();
    for (const row of original.matrix) {
        for (const { file, test: title } of [row.positive, row.negative]) {
            results.set(file + '#' + title, {
                name: file,
                assertionResults: (row.suites ?? ['unit']).map(suite => ({ title, status: 'passed', ancestorTitles: [suite] })),
            });
        }
    }
    const report = { success: true, testResults: [...results.values()] };
    validate(original, report);
    const suite = report.testResults.find(s => s.assertionResults.length > 1);
    const sample = suite.assertionResults.pop();
    assert.throws(() => validate(original, report), /unsuccessful test/);
    suite.assertionResults.push(suite.assertionResults[0]);
    assert.throws(() => validate(original, report), /missing suite/);
    suite.assertionResults.pop();
    suite.assertionResults.push(sample);
    sample.status = 'skipped';
    assert.throws(() => validate(original, report), /unsuccessful test/);
    assert.throws(() => validate(original, { success: false }), /Unsuccessful Node suite/);
});

test('session report evidence must match the individual verdict and case polarity', () => {
    for (const change of [
        row => {
            row.negative.vector.verdict.field = 'unknown';
        },
        row => {
            row.negative.vector.verdict.value = 'missing';
        },
        row => {
            row.positive = row.negative;
        },
        row => {
            delete row.negative.vector.verdict;
        },
    ]) {
        const data = structuredClone(original);
        const row = data.matrix.find(r => r.negative.vector?.verdict?.value === 'invalid');
        change(row);
        assert.throws(() => validate(data), /wrong (session price verdict|vector outcome)/);
    }
});

test('head selection evidence distinguishes quorum backing from a successful selection', () => {
    for (const change of [
        row => {
            row.positive.vector.verdict.value++;
        },
        row => {
            row.negative.vector.verdict.field = 'headRevision';
        },
        row => {
            delete row.negative.vector.verdict;
        },
        row => {
            row.negative = row.positive;
        },
    ]) {
        const data = structuredClone(original);
        const row = data.matrix.find(r => r.negative.vector?.group === 'headSelections');
        change(row);
        assert.throws(() => validate(data), /wrong head quorum verdict/);
    }
});
