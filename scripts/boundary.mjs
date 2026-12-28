// Conservative source graph: include type-only edges in the review boundary.
import { readFileSync, writeFileSync } from 'node:fs';
import { join, posix, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import ts from 'typescript';
import { inventory, sha256 } from './verify-audit.mjs';

const root = resolve(import.meta.dirname, '..');
const baseline = join(root, 'docs/audit/software-boundary.json');
const external = ['@noble/curves', '@noble/hashes', '@vanaheimr/cose', '@vanaheimr/dcc', '@vanaheimr/metrological-cbor'];
const entry = 'src/index.ts';
const client = 'src/client.ts';
const forbidden = new Set([
    'fetch',
    'WebSocket',
    'XMLHttpRequest',
    'EventSource',
    'sendBeacon',
    'localStorage',
    'sessionStorage',
    'indexedDB',
    'Worker',
    'SharedWorker',
    'require',
    'eval',
    'Function',
    'process',
    'Deno',
    'Bun',
]);
const seeds = [
    'report/signature',
    'proofs/trustContext',
    'verifier/measurementKeys',
    'verifier/historicalMeasurements',
    'verifier/checkpoints',
    'verifier/checkpointEvidenceRecord',
    'verifier/longTermEvidence',
    'verifier/evidence',
    'verifier/documentKeys',
    'verifier/archiveRedaction',
    'verifier/sessionPrices',
    'verifier/sessionCost',
    'verifier/qiDigital',
    'verifier/trustTransitions',
    'verifier/trustList',
    'verifier/observationArchive',
    'verifier/sourceHeads',
    'verifier/lastSeenVersions',
    'verifier/epochRecovery',
    'history/headSelection',
    'verifier/absenceProof',
    'verifier/offers',
    'verifier/statusAvailability',
    'verifier/version',
].map(name => 'src/' + name + '.ts');

export function inspectModule(file, source) {
    const ast = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true);
    const dependencies = new Set();
    const ambient = new Set();
    function reject(detail) {
        throw new Error(file + ' violates software separation: ' + detail);
    }
    if (ast.parseDiagnostics.length) reject('invalid syntax');
    if (file === entry && ast.statements.some(s => !ts.isExportDeclaration(s) || !s.moduleSpecifier))
        reject('public entry must only re-export modules');
    function visit(node) {
        if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) {
            const specifier = node.moduleSpecifier?.text;
            if (specifier?.startsWith('.')) {
                const target = posix.join(posix.dirname(file), specifier);
                if (!target.startsWith('src/') || target === entry || (target === client && file !== entry))
                    reject('forbidden import ' + target);
                dependencies.add(target);
            } else if (specifier) {
                if (
                    !external.some(pkg => specifier === pkg || specifier.startsWith(pkg + '/')) ||
                    specifier.includes('..') ||
                    specifier.includes('\\')
                )
                    reject('unapproved import ' + specifier);
                dependencies.add(specifier);
            }
        }
        if (ts.isImportEqualsDeclaration(node) || ts.isImportTypeNode(node) || node.kind === ts.SyntaxKind.ImportKeyword)
            reject('indirect import');
        if (ts.isIdentifier(node) && forbidden.has(node.text) && !(file === client && node.text === 'fetch'))
            reject('host API ' + node.text);
        if (ts.isIdentifier(node) && node.text === 'globalThis') {
            let parent = node.parent;
            while (ts.isAsExpression(parent) || ts.isParenthesizedExpression(parent)) parent = parent.parent;
            const property = ts.isPropertyAccessExpression(parent) ? parent.name.text : undefined;
            if (!(file === 'src/crypto/rsa.ts' && property === 'crypto') && !(file === client && property === 'fetch'))
                reject('globalThis access');
            ambient.add('globalThis.' + property);
        }
        if (
            ts.isPropertyAccessExpression(node) &&
            ['Date.now', 'performance.now', 'globalThis.crypto.getRandomValues'].includes(node.getText())
        )
            ambient.add(node.getText());
        ts.forEachChild(node, visit);
    }
    visit(ast);
    return { dependencies: [...dependencies].sort(), ambient: [...ambient].sort() };
}

export function boundary() {
    const graph = {};
    for (const file of inventory(root, 'src/')) {
        if (!file.endsWith('.ts')) throw new Error('Unclassified source ' + file);
        graph[file] = inspectModule(file, readFileSync(join(root, file), 'utf8'));
    }
    for (const [file, info] of Object.entries(graph))
        for (const target of info.dependencies)
            if (target.startsWith('src/') && !graph[target]) throw new Error(file + ' unresolved import ' + target);
    const core = new Set(seeds);
    for (const file of core) {
        if (!graph[file]) throw new Error('Missing verification entry ' + file);
        for (const dependency of graph[file].dependencies) if (dependency.startsWith('src/')) core.add(dependency);
    }
    const matrix = JSON.parse(readFileSync(join(root, 'docs/audit/traceability.json'), 'utf8'));
    for (const { id, implementation } of matrix)
        if (!core.has(implementation.file)) throw new Error(id + ' implementation outside the review boundary');
    const modules = Object.entries(graph).map(([file, info]) => ({
        file,
        role: file === entry ? 'exports' : file === client ? 'transport' : core.has(file) ? 'verification' : 'support',
        ...info,
    }));
    return { roots: seeds, modules };
}

export function checkBoundary(write = false) {
    const graph = boundary();
    const text = JSON.stringify(graph, null, 2) + '\n';
    if (write) writeFileSync(baseline, text);
    else if (text !== readFileSync(baseline, 'utf8').replaceAll('\r\n', '\n'))
        throw new Error('Software boundary changed. Review the dependency graph before updating its baseline.');
    return { ...graph, files: graph.modules.map(({ file }) => ({ file, sha256: sha256(readFileSync(join(root, file))) })) };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
    const args = process.argv.slice(2);
    if (args.length && (args.length !== 1 || args[0] !== '--write')) throw new Error('Expected only --write');
    const result = checkBoundary(args.length === 1);
    console.log(
        result.modules.length +
            ' source modules, ' +
            result.modules.filter(m => m.role === 'verification').length +
            ' in the verification closure.',
    );
}
