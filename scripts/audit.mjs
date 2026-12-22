// Review metadata only. Never import verifier code, fixtures or test modules into this process.
import { readFileSync, writeFileSync } from 'node:fs';
import { relative, resolve } from 'node:path';
import process from 'node:process';
import { pathToFileURL } from 'node:url';
import ts from 'typescript';
import { reviewSpecification, renderSpecification } from './specification.mjs';

const root = resolve(import.meta.dirname, '..');
const read = file => readFileSync(resolve(root, file), 'utf8').replaceAll('\r\n', '\n');
const json = file => JSON.parse(read(file));
const sources = new Map();
const vectors = new Map();

function requireThat(condition, message) {
    if (!condition) throw new Error(message);
}

export function loadAudit() {
    return {
        requirements: json('docs/audit/requirements.json'),
        matrix: json('docs/audit/traceability.json'),
        threats: read('docs/audit/threat-model.md'),
    };
}

// Only named exports and literal Vitest titles are stable references for the matrix.
function inspect(file) {
    if (sources.has(file)) return sources.get(file);
    const ast = ts.createSourceFile(file, read(file), ts.ScriptTarget.Latest, true);
    const symbols = new Set();
    const tests = [];
    const steps = new Set();
    const codes = new Set();
    for (const node of ast.statements) {
        if ((file === 'src/verificationTrace.ts' || file === 'src/errors.ts') && ts.isVariableStatement(node)) {
            for (const item of node.declarationList.declarations) {
                const name = item.name.getText();
                if (name === 'refusalCodes') {
                    const values = item.initializer.expression;
                    requireThat(
                        ts.isArrayLiteralExpression(values) && values.elements.every(ts.isStringLiteral),
                        'Expected literal reason codes',
                    );
                    for (const value of values.elements) codes.add(value.text);
                    continue;
                }
                if (name !== 'requirements' && name !== 'measurementKeyReasons') continue;
                const object = ts.isAsExpression(item.initializer) ? item.initializer.expression : item.initializer;
                requireThat(ts.isObjectLiteralExpression(object), 'Expected literal map for ' + name);
                for (const property of object.properties) {
                    if (name === 'requirements') steps.add(property.name.text);
                    else codes.add(property.initializer.text);
                }
            }
        }
        if (!node.name || !node.modifiers?.some(m => m.kind === ts.SyntaxKind.ExportKeyword)) continue;
        if (ts.isFunctionDeclaration(node) || ts.isClassDeclaration(node)) symbols.add(node.name.text);
        if (ts.isClassDeclaration(node)) {
            for (const member of node.members)
                if (ts.isMethodDeclaration(member)) symbols.add(node.name.text + '.' + member.name.getText());
        }
    }
    function visit(node) {
        if (
            ts.isCallExpression(node) &&
            ts.isIdentifier(node.expression) &&
            ['test', 'it'].includes(node.expression.text) &&
            node.arguments.length >= 2 &&
            ts.isStringLiteralLike(node.arguments[0])
        )
            tests.push(node.arguments[0].text);
        ts.forEachChild(node, visit);
    }
    if (file.startsWith('tests/')) visit(ast);
    const result = { symbols, tests, steps, codes };
    sources.set(file, result);
    return result;
}

const textField = value => typeof value === 'string' && value.trim().length > 0;
const unique = values => Array.isArray(values) && new Set(values).size === values.length;

// Conformance cases obtain their Vitest title from a frozen vector instead of a literal.
// An accepted session report can contain an adverse decision on one axis.
const priceVerdicts = {
    signatures: { positive: ['valid'], negative: ['invalid', 'missing'] },
    agreement: { positive: ['valid'], negative: ['invalid', 'missing'] },
    applicability: { positive: ['bound'], negative: ['missing', 'unbound', 'invalid', 'unsupported', 'ambiguous'] },
    publication: { positive: ['valid'], negative: ['missing', 'invalid', 'incomplete'] },
    publicationBeforeStart: { positive: ['witnessed-before-signed-start'], negative: ['not-proven', 'invalid'] },
    customerConsent: {
        positive: ['bilateral-receipt-verified', 'driver-pinned-receipt-verified'],
        negative: ['invalid', 'not-proven'],
    },
};

function checkVector(sample, kind, check) {
    const { file, group, id } = sample.vector;
    check(
        sample.file === 'tests/conformance.test.ts' && /^tests\/vectors\/poi-[a-z-]+\.json$/.test(file),
        'invalid vector source',
    );
    if (!vectors.has(file)) vectors.set(file, json(file));
    const cases = vectors.get(file)[group];
    check(Array.isArray(cases) && cases.filter(v => v.id === id).length === 1, 'missing or ambiguous vector ' + id);
    const vector = cases.find(v => v.id === id);
    const selection = file === 'tests/vectors/poi-histories.json' && group === 'headSelections';
    if (selection) {
        // A successful selection can still leave the head without an authenticated quorum.
        const { field, value } = sample.vector.verdict ?? {};
        check(
            vector.expected === 'accepted' &&
                field === 'headQuorumAnchoredRevision' &&
                vector.result?.[field] === value &&
                (kind === 'positive' ? Number.isSafeInteger(value) && value >= 0 : value === null),
            'wrong head quorum verdict ' + id,
        );
    } else if (sample.vector.verdict !== undefined) {
        const { field, value } = sample.vector.verdict ?? {};
        check(
            file === 'tests/vectors/poi-verifier.json' &&
                group === 'vectors' &&
                vector.kind === 'sessionPrice' &&
                vector.expected === 'accepted' &&
                typeof field === 'string' &&
                Object.hasOwn(priceVerdicts, field) &&
                priceVerdicts[field][kind].includes(value) &&
                vector.result?.[field] === value,
            'wrong session price verdict ' + id,
        );
    } else check(vector.expected === (kind === 'positive' ? 'accepted' : 'refused'), 'wrong vector outcome ' + id);
    check(
        !vector.knownDeviations?.includes('wwcp-poi.ts') &&
            !vector.notApplicable?.includes('wwcp-poi.ts') &&
            !vector.requires?.length,
        'vector is not passing evidence for TypeScript ' + id,
    );
    const label = file.endsWith('/poi-refusals.json') ? vector.kind : vector.expected;
    check(sample.test === id + (selection ? '' : ' (' + label + ')') + ': ' + vector.description, 'changed vector title ' + id);
}

export function validate({ requirements, matrix, threats }, report) {
    const ids = requirements.map(row => row.id);
    requireThat(ids.length && unique(ids), 'Empty or duplicate requirement IDs');
    const threatIds = Array.from(threats.matchAll(/^## (THR-\d{3})$/gm), match => match[1]);
    requireThat(unique(threatIds), 'Duplicate threat IDs');
    const entries = new Map(matrix.map(row => [row.id, row]));
    requireThat(entries.size === matrix.length && matrix.every(row => ids.includes(row.id)), 'Duplicate or orphan matrix entry');
    const { steps } = inspect('src/verificationTrace.ts');
    const { codes } = inspect('src/errors.ts');
    const mapped = new Set();
    const cases = new Set();
    if (report !== undefined) requireThat(report?.success === true, 'Unsuccessful Node suite');
    const runs = new Map();
    for (const suite of report?.testResults ?? []) {
        const file = relative(root, resolve(root, suite.name)).replaceAll('\\', '/');
        for (const test of suite.assertionResults) {
            const key = file + '#' + test.title;
            if (!runs.has(key)) runs.set(key, []);
            runs.get(key).push(test);
        }
    }

    for (const { id, status, source, rule, threats: risks } of requirements) {
        const check = (ok, message) => requireThat(ok, id + ' - ' + message);
        check(/^REQ-[A-Z]+-\d{3}$/.test(id) && textField(rule), 'invalid ID or rule');
        check(status === 'implemented', 'open requirement');
        check(
            /^(WWCP\/POI \d+(?:\.\d+)?(, \d+(?:\.\d+)?)*|Example A10|Local policy|Implementation profile)$/.test(source),
            'unknown source',
        );
        check(unique(risks) && risks.length && risks.every(risk => threatIds.includes(risk)), 'missing or unknown threat');
        const entry = entries.get(id);
        check(entry, 'missing matrix entry');
        if (entry.suites !== undefined)
            check(unique(entry.suites) && entry.suites.length && entry.suites.every(textField), 'invalid suite names');
        const impl = entry.implementation;
        check(
            /^src\/(\w+\/)*\w+\.ts$/.test(impl?.file) && inspect(impl.file).symbols.has(impl.symbol),
            'missing implementation ' + impl?.symbol,
        );
        check(unique(entry.steps) && unique(entry.codes), 'invalid steps or codes');
        for (const step of entry.steps) {
            check(steps.has(step), 'unknown trace step ' + step);
            mapped.add(step);
        }
        for (const code of entry.codes) check(codes.has(code), 'unknown reason code ' + code);
        for (const kind of ['positive', 'negative']) {
            const sample = entry[kind];
            check(
                /^tests\/\w+\.test\.ts$/.test(sample?.file) && textField(sample.test) && textField(sample.expected),
                'missing ' + kind + ' case',
            );
            const key = sample.file + '#' + sample.test;
            if (sample.vector) checkVector(sample, kind, check);
            else
                check(
                    inspect(sample.file).tests.filter(title => title === sample.test).length === 1,
                    'missing or ambiguous test ' + key,
                );
            if (report) {
                const matches = runs.get(key) ?? [];
                check(
                    matches.length === (entry.suites?.length ?? 1) && matches.every(t => t.status === 'passed'),
                    'missing, ambiguous or unsuccessful test result for ' + key,
                );
                for (const suite of entry.suites ?? [])
                    check(matches.filter(t => t.ancestorTitles.join(' ') === suite).length === 1, 'missing suite ' + suite);
            }
            cases.add(key);
        }
        check(entry.positive.expected !== entry.negative.expected, 'identical expected outcomes');
    }
    for (const step of steps) requireThat(mapped.has(step), 'Unmapped trace step ' + step);
    const executions = report ? [...cases].reduce((count, key) => count + runs.get(key).length, 0) : 0;
    const specification = reviewSpecification(requirements);
    return { entries, threatIds, caseCount: cases.size, stepCount: steps.size, executions, specification };
}

// Keep generated files independent of the local checkout path, line endings and test timings.
const code = value => '`' + value + '`';
const list = values => values.map(code).join(', ') || '—';
const anchor = (file, id) => '[' + id + '](' + file + '.md#' + id.toLowerCase() + ')';
const link = (label, file) => '[' + label + '](../../' + file + ')';

export function render(data, { entries, threatIds, caseCount, stepCount, specification }) {
    const header = '<!-- Generated by npm run audit:generate. Edit the JSON sources. -->\n\n';
    const catalog = [
        header + '# Verification requirements',
        '',
        'See the [specification review](specification-review.md) and [traceability matrix](traceability.md).',
        'Each row states an acceptance criterion for this review. Source references give its context.',
        '',
        '| Requirement | Source | Acceptance criterion | Threats |',
        '| --- | --- | --- | --- |',
    ];
    const matrix = [
        header + '# Requirements traceability matrix',
        '',
        'The [catalogue](requirements.md) covers ' +
            data.requirements.length +
            ' requirements, ' +
            stepCount +
            ' trace IDs and ' +
            caseCount +
            ' distinct Node test declarations.',
        'These are mappings. Use [the review procedure](README.md) for execution evidence.',
        'Trace IDs and reason codes are selected observations across the call path. A dash means no dedicated mapping.',
        'One test may exercise both sides of a boundary.',
        '',
        '## Threat index',
        '',
        '| Threat | Requirements |',
        '| --- | --- |',
    ];
    for (const threat of threatIds) {
        const ids = data.requirements.filter(row => row.threats.includes(threat)).map(row => anchor('traceability', row.id));
        matrix.push(
            '| ' + anchor('threat-model', threat) + ' | ' + (ids.join(', ') || 'External control, see threat entry') + ' |',
        );
    }
    for (const { id, source, rule, threats } of data.requirements) {
        const { implementation, steps, codes, positive, negative, suites } = entries.get(id);
        const risks = threats.map(risk => anchor('threat-model', risk)).join(', ');
        catalog.push(
            '| ' + anchor('traceability', id) + ' | ' + source + ' | ' + rule.replaceAll('|', '\\|') + ' | ' + risks + ' |',
        );
        matrix.push(
            '',
            '## ' + id,
            '',
            rule,
            '',
            source + ' · ' + risks,
            '',
            '- Implementation ' + link(code(implementation.symbol), implementation.file),
            ...(suites ? ['- Required suites ' + list(suites)] : []),
            '- Trace ' + list(steps),
            '- Reasons ' + list(codes),
            '',
            '| Case | Test | Expected observation |',
            '| --- | --- | --- |',
        );
        for (const [label, sample] of [
            ['Positive', positive],
            ['Negative', negative],
        ]) {
            const title = sample.vector ? link(code(sample.vector.id), sample.vector.file) : sample.test.replaceAll('|', '\\|');
            const verdict = sample.vector?.verdict;
            const observation = sample.vector
                ? sample.test.slice(sample.test.indexOf(': ') + 2) +
                  (verdict ? ' (' + verdict.field + ' = ' + verdict.value + ')' : '')
                : sample.expected;
            matrix.push(
                '| ' +
                    label +
                    ' | ' +
                    link(code(sample.file.slice(6)), sample.file) +
                    ' — ' +
                    title +
                    ' | ' +
                    observation.replaceAll('|', '\\|') +
                    ' |',
            );
        }
    }
    return {
        'requirements.md': catalog.join('\n') + '\n',
        'traceability.md': matrix.join('\n') + '\n',
        'specification-review.md': renderSpecification(specification),
    };
}

export function checkGenerated(file, expected, actual) {
    requireThat(actual === expected, file + ' is stale. Run npm run audit:generate');
}

function main(args) {
    const write = args.length === 1 && args[0] === '--write';
    const run = args.length === 2 && args[0] === '--report';
    requireThat(!args.length || write || run, 'Expected --write or --report <Vitest JSON>');
    const data = loadAudit();
    const result = validate(data, run ? json(args[1]) : undefined);
    for (const [name, content] of Object.entries(render(data, result))) {
        const file = 'docs/audit/' + name;
        if (write) writeFileSync(resolve(root, file), content);
        else checkGenerated(file, content, read(file));
    }
    console.log(
        'Catalogue coverage ' +
            result.entries.size +
            '/' +
            data.requirements.length +
            ' mapped, ' +
            result.stepCount +
            ' trace IDs, ' +
            result.caseCount +
            ' distinct test references.',
    );
    if (run) console.log(result.executions + ' mapped test executions passed in the supplied report.');
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main(process.argv.slice(2));
