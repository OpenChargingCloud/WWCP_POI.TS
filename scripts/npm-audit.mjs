import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const levels = ['critical', 'high', 'moderate', 'low', 'info'];
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);

export function auditResult(json, exitCode) {
    const incomplete = {
        status: 'audit-incomplete',
        text: 'Missing, inconsistent or unsuccessful npm report. Inspect the audit artifact.',
    };
    let report;
    try {
        report = JSON.parse(json);
    } catch {
        return incomplete;
    }
    if (
        !object(report) ||
        'error' in report ||
        report.auditReportVersion !== 2 ||
        !object(report.vulnerabilities) ||
        !object(report.metadata?.vulnerabilities)
    )
        return incomplete;

    const counts = report.metadata.vulnerabilities;
    const entries = Object.entries(report.vulnerabilities);
    if (counts.total !== entries.length || (exitCode !== 0 && !(exitCode === 1 && entries.length))) return incomplete;
    const rows = [];
    for (const [name, finding] of entries) {
        if (
            !object(finding) ||
            finding.name !== name ||
            !levels.includes(finding.severity) ||
            !/^(@[\w.-]+\/)?[\w.-]+$/.test(name)
        )
            return incomplete;
        const fix = finding.fixAvailable === false ? 'no' : finding.fixAvailable ? 'yes' : 'unknown';
        rows.push('| `' + name + '` | ' + finding.severity + ' | ' + fix + ' |');
    }
    for (const level of levels)
        if (counts[level] !== entries.filter(([, entry]) => entry.severity === level).length) return incomplete;

    const summary = levels.map(level => level + ' ' + counts[level]).join(' / ');
    if (!rows.length) return { status: 'clean', text: summary };
    return {
        status: 'vulnerabilities-found',
        text: summary + '\n\n| Package | Severity | Fix available |\n| --- | --- | --- |\n' + rows.join('\n'),
    };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
    console.log('## npm audit\n');
    for (const [file, title, code] of [
        ['audit-prod.json', 'Runtime dependencies', process.argv[2]],
        ['audit-all.json', 'Including build-time dependencies', process.argv[3]],
    ]) {
        let json = '';
        try {
            json = readFileSync(file, 'utf8');
        } catch {
            /* Missing output is an incomplete audit. Still render the other report. */
        }
        const result = auditResult(json, Number(code));
        console.log('### ' + title + ' (' + result.status + ')\n\n' + result.text + '\n');
        if (result.status === 'audit-incomplete') process.exitCode = 2;
        else if (result.status === 'vulnerabilities-found' && !process.exitCode) process.exitCode = 1;
    }
}
