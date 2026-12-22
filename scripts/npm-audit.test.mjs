import assert from 'node:assert/strict';
import test from 'node:test';
import { auditResult } from './npm-audit.mjs';

const counts = { info: 0, low: 0, moderate: 0, high: 0, critical: 0, total: 0 };
const clean = { auditReportVersion: 2, vulnerabilities: {}, metadata: { vulnerabilities: counts } };
const advisory = {
    ...clean,
    metadata: { vulnerabilities: { ...counts, high: 1, total: 1 } },
    vulnerabilities: { '@test/package': { name: '@test/package', severity: 'high', fixAvailable: false } },
};

test('a successful empty audit needs a complete report and a successful exit', () => {
    assert.equal(auditResult(JSON.stringify(clean), 0).status, 'clean');
    assert.equal(auditResult(JSON.stringify(clean), 1).status, 'audit-incomplete');
});

test('reports findings even when npm audit-level suppresses the nonzero exit', () => {
    for (const code of [0, 1]) {
        const result = auditResult(JSON.stringify(advisory), code);
        assert.equal(result.status, 'vulnerabilities-found');
        assert.match(result.text, /@test\/package/);
    }
});

test('registry errors, missing fields and contradictory counts never produce a clean summary', () => {
    for (const report of [
        '',
        '{',
        'null',
        '{}',
        ...[
            { error: { code: 'ENOAUDIT' } },
            { ...clean, error: 'network' },
            { ...clean, auditReportVersion: 3 },
            { ...clean, vulnerabilities: [] },
            { ...clean, metadata: { vulnerabilities: { total: 0 } } },
            { ...advisory, metadata: clean.metadata },
            { ...advisory, vulnerabilities: { broken: null } },
            { ...advisory, metadata: { vulnerabilities: { ...counts, low: 1, total: 1 } } },
        ].map(value => JSON.stringify(value)),
    ]) {
        assert.equal(auditResult(report, 0).status, 'audit-incomplete');
        assert.equal(auditResult(report, 1).status, 'audit-incomplete');
    }
    assert.equal(auditResult(JSON.stringify(advisory), 2).status, 'audit-incomplete');
});
