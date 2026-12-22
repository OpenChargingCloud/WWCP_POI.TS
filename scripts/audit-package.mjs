// Build a fresh review package using the installed toolchain. Never reuse reports from a previous run.
import { execFileSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, relative, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { loadAudit, validate } from './audit.mjs';
import { reproduce } from './reproduce-build.mjs';
import { checkBoundary } from './boundary.mjs';
import { releaseKey, signArchive } from './audit-signature.mjs';
import { inventory, manifest, sha256, verify } from './verify-audit.mjs';

const root = resolve(import.meta.dirname, '..');
const read = file => JSON.parse(readFileSync(file, 'utf8'));
const write = (file, value) => writeFileSync(file, JSON.stringify(value, null, 2) + '\n');
const git = (...args) => execFileSync('git', args, { cwd: root, encoding: 'utf8' }).trimEnd();
const names = (...args) =>
    git('ls-files', '-z', ...args)
        .split('\0')
        .filter(Boolean);

export function snapshot(allowDirty) {
    const commit = git('rev-parse', 'HEAD');
    const changes = git('status', '--porcelain=v1', '--untracked-files=all', '-z').split('\0').filter(Boolean);
    if (changes.length && !allowDirty)
        throw new Error('Review requires a clean checkout. Use --allow-dirty only for a local draft.');
    if (names('--unmerged').length) throw new Error('Resolve merge conflicts before packaging');
    const extra = names('--others', '--exclude-standard');
    for (const file of extra) {
        if (!/^(?:docs\/audit\/[\w-]+\.(?:md|json)|scripts\/[\w.-]+\.mjs|(?:src|tests|examples)\/[\w/.-]+\.ts)$/.test(file))
            throw new Error('Review untracked file before packaging: ' + file);
    }
    const files = [...names('--cached'), ...extra].filter(file => existsSync(join(root, file))).sort();
    const hashes = manifest(root, files);
    return { commit, changes, files, sourceSHA256: sha256(hashes) };
}

export function requirementResults(data, report) {
    const checked = validate(data, report);
    return {
        declared: data.requirements.length,
        passed: checked.entries.size,
        traceSteps: checked.stepCount,
        testDeclarations: checked.caseCount,
        executions: checked.executions,
        specification: checked.specification,
        results: data.requirements.map(({ id }) => {
            const row = checked.entries.get(id);
            const cases = kind => {
                const { file, test } = row[kind];
                return report.testResults
                    .filter(s => s.name === file)
                    .flatMap(s =>
                        s.assertionResults
                            .filter(t => t.title === test)
                            .map(t => ({ file, fullName: t.fullName, status: t.status })),
                    );
            };
            return { id, positive: cases('positive'), negative: cases('negative') };
        }),
    };
}

function packageAudit(allowDirty, sign) {
    if (Number(process.versions.node.split('.')[0]) < 26)
        throw new Error('Use Node 26 or newer for the independent composite OpenSSL check');
    const npm = process.env.npm_execpath;
    if (!npm) throw new Error('Run npm run audit:package');
    const start = snapshot(allowDirty);
    const dirty = start.changes.length > 0;
    const fingerprint = sign ? releaseKey(start.commit, dirty) : undefined;
    const pkg = read(join(root, 'package.json'));
    const started = new Date().toISOString();
    const artifacts = join(root, 'artifacts');
    mkdirSync(artifacts, { recursive: true });
    const run = mkdtempSync(join(artifacts, 'audit-' + start.commit.slice(0, 12) + (dirty ? '-draft-' : '-')));
    const folder = join(run, 'evidence');
    const reports = join(folder, 'reports');
    const source = join(folder, 'source');
    const steps = [];
    mkdirSync(reports, { recursive: true });
    console.log('Preparing ' + run);
    const paths = file => relative(root, file).replaceAll('\\', '/');
    // npm pack needs writable scratch space. Only reproduce() needs the provisioned dependency cache.
    const env = {
        ...process.env,
        npm_config_cache: join(run, 'npm-cache'),
        npm_config_offline: 'true',
        npm_config_update_notifier: 'false',
    };

    function command(label, args, extra = {}) {
        console.log('Checking ' + label);
        const output = execFileSync(process.execPath, args, {
            cwd: root,
            env: { ...env, ...extra },
            encoding: 'utf8',
            stdio: ['ignore', 'pipe', 'inherit'],
            maxBuffer: 64 * 1024 * 1024,
        });
        steps.push(label);
        return output;
    }
    const npmJSON = (...args) => JSON.parse(command(args[0], [npm, ...args]));
    for (const file of start.files) {
        const to = join(source, file);
        mkdirSync(dirname(to), { recursive: true });
        copyFileSync(join(root, file), to);
    }
    const hashes = manifest(source, inventory(source));
    if (sha256(hashes) !== start.sourceSHA256) throw new Error('Source changed during copy');
    writeFileSync(join(folder, 'source.sha256'), hashes);
    writeFileSync(
        join(reports, 'vectors.sha256'),
        manifest(
            source,
            start.files.filter(f => f.startsWith('tests/vectors/')),
        ),
    );

    const sbom = npmJSON('sbom', '--package-lock-only', '--sbom-format=cyclonedx');
    if (
        sbom.bomFormat !== 'CycloneDX' ||
        sbom.metadata.component.name !== pkg.name ||
        sbom.metadata.component.version !== pkg.version ||
        !sbom.components.length
    )
        throw new Error('Unexpected lockfile SBOM');
    write(join(reports, 'sbom.cdx.json'), sbom);
    write(join(reports, 'installed.json'), npmJSON('ls', '--all', '--json'));
    for (const task of ['audit:check', 'vectors:check', 'typecheck', 'lint', 'build']) command(task, [npm, 'run', task]);
    const reproduction = reproduce(join(reports, 'reproducibility.json'), true);
    steps.push('build:reproduce --against-dist');
    const boundary = checkBoundary();
    write(join(reports, 'software-boundary.json'), boundary);
    steps.push('software-boundary');
    const openssl = command('OpenSSL', ['tests/build/verify-composite-openssl.mjs']);
    writeFileSync(join(reports, 'openssl.txt'), openssl);
    for (const outcome of ['accepted', 'revoked']) {
        const result = command(outcome, [
            '--import',
            'tsx',
            'examples/verification-trace.ts',
            ...(outcome === 'revoked' ? ['--revoked'] : []),
        ]);
        write(join(reports, outcome + '.json'), JSON.parse(result));
    }

    // Keep the canonical JSON bytes. Pretty-printing would invalidate the report profile.
    const exampleReport = join(reports, 'verification-report.json');
    writeFileSync(exampleReport, command('verification report', ['--import', 'tsx', 'examples/verification-report.ts']));
    command('offline replay', ['--import', 'tsx', 'examples/verification-report.ts', '--json', paths(exampleReport)]);

    const totals = {};
    // Surface missing Chromium installations before starting the long coverage run.
    for (const suite of ['browser', 'bundle', 'node']) {
        const reportFile = join(reports, suite + '.json');
        const args = [
            'node_modules/vitest/vitest.mjs',
            'run',
            '--config',
            suite === 'node' ? 'vitest.config.ts' : 'vitest.' + suite + '.config.ts',
            '--reporter=json',
            '--outputFile=' + paths(reportFile),
        ];
        if (suite === 'node')
            args.push(
                '--coverage',
                '--coverage.reporter=json-summary',
                '--coverage.reportsDirectory=' + paths(join(run, 'coverage')),
            );
        command(suite, args);
        const report = read(reportFile);
        if (!report.success || !report.numTotalTests || report.numPassedTests !== report.numTotalTests)
            throw new Error('Incomplete ' + suite + ' results');
        totals[suite] = report.numPassedTests;
        for (const result of report.testResults) result.name = paths(result.name);
        write(reportFile, report);
        if (suite === 'node') {
            const requirements = requirementResults(loadAudit(), report);
            write(join(reports, 'requirements.json'), requirements);
        }
    }

    const coverage = read(join(run, 'coverage', 'coverage-summary.json'));
    if (!coverage.total?.branches?.total) throw new Error('Missing branch coverage');
    write(
        join(reports, 'coverage.json'),
        Object.fromEntries(Object.entries(coverage).map(([file, value]) => [file === 'total' ? file : paths(file), value])),
    );
    command('benchmark', ['--import', 'tsx', 'tests/build/verification-benchmark.mjs'], {
        WWCP_BENCHMARK_OUTPUT: join(reports, 'benchmark.json'),
    });
    const build = join(root, 'dist');
    for (const file of inventory(build)) {
        const to = join(folder, 'dist', file);
        mkdirSync(dirname(to), { recursive: true });
        copyFileSync(join(build, file), to);
    }
    const npmVersion = command('npm version', [npm, '--version']).trim();
    if (JSON.stringify(start) !== JSON.stringify(snapshot(allowDirty)))
        throw new Error('Checkout changed during review. Start a new run.');
    write(join(folder, 'revision.json'), {
        format: 2,
        name: pkg.name,
        version: pkg.version,
        commit: start.commit,
        dirty,
        expectedSigningFingerprint: fingerprint ?? null,
        changes: start.changes,
        sourceSHA256: start.sourceSHA256,
        started,
        completed: new Date().toISOString(),
        node: process.version,
        npm: npmVersion,
        openssl: process.versions.openssl,
        platform: process.platform,
        arch: process.arch,
        steps,
        totals,
    });
    const requirements = read(join(reports, 'requirements.json'));
    const summary = [
        '# WWCP_POI.TS ' + pkg.version + ' verification report',
        '',
        dirty ? '**DRAFT. The source includes uncommitted changes.**' : 'Clean Git checkout at capture.',
        fingerprint ? 'Verify the detached archive signature with your independent key pin.' : 'Unsigned audit archive.',
        '',
        'Base commit `' + start.commit + '`',
        '',
        'Source inventory SHA-256 `' + start.sourceSHA256 + '`',
        '',
        '[Review procedure](source/docs/audit/README.md) · [Revision and environment](revision.json) · [Matrix](source/docs/audit/traceability.md)',
        '',
        '| Evidence | Result |',
        '| --- | --- |',
        ...Object.entries(totals).map(([name, count]) => '| [' + name + '](reports/' + name + '.json) | ' + count + ' passed |'),
        '| [Catalogue](reports/requirements.json) | ' +
            requirements.passed +
            '/' +
            requirements.declared +
            ' requirements with passing mapped tests |',
        '| [Specification review](source/docs/audit/specification-review.md) | ' +
            requirements.specification.counts.partial +
            ' ranges with partial evidence |',
        '| [Independent rebuilds](reports/reproducibility.json) | ' +
            Object.keys(reproduction.builds[0].files).length +
            ' matching files and identical npm archives |',
        '| [Software boundary](reports/software-boundary.json) | ' +
            boundary.modules.filter(m => m.role === 'verification').length +
            ' verification modules |',
        ...Object.entries(coverage.total)
            .filter(([, value]) => value.total)
            .map(
                ([key, value]) =>
                    '| [Node ' +
                    key +
                    '](reports/coverage.json) | ' +
                    value.covered +
                    '/' +
                    value.total +
                    ' (' +
                    value.pct +
                    '%) |',
            ),
        '',
        '[Accepted trace](reports/accepted.json) · [Refusal](reports/revoked.json) · [OpenSSL](reports/openssl.txt) · [Benchmark](reports/benchmark.json)',
        '',
        '[CycloneDX lockfile SBOM](reports/sbom.cdx.json) · [Installed dependencies](reports/installed.json) · [Vector digests](reports/vectors.sha256)',
        '',
        'Use an independently trusted copy of scripts/verify-audit.mjs and the manifest digest from the producer.',
        'The manifest covers all regular files except itself. The catalogue covers the declared review scope only.',
        'The captured source contains public test keys. Never deploy them as trust anchors.',
        '',
    ];
    writeFileSync(join(folder, 'README.md'), summary.join('\n'));
    writeFileSync(join(folder, 'SHA256SUMS'), manifest(folder, inventory(folder)));
    const verified = verify(folder);
    const archive = run + '.tar.gz';
    const partial = join(run, 'bundle.tar.gz');
    execFileSync('tar', ['-czf', 'bundle.tar.gz', 'evidence'], { cwd: run });
    const archiveDigest = sha256(readFileSync(partial));
    if (fingerprint) signArchive(partial, fingerprint);
    renameSync(partial, archive);
    if (fingerprint) renameSync(partial + '.asc', archive + '.asc');
    writeFileSync(archive + '.sha256', archiveDigest + '  ' + basename(archive) + '\n');
    console.log(summary.slice(0, 17).join('\n'));
    console.log('SHA256SUMS digest ' + verified.digest);
    console.log('Archive ' + archive + '\nSHA-256 ' + archiveDigest);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
    const args = process.argv.slice(2);
    if (args.length && (args.length !== 1 || !['--allow-dirty', '--sign'].includes(args[0])))
        throw new Error('Usage: npm run audit:package [-- --allow-dirty | --sign]');
    packageAudit(args[0] === '--allow-dirty', args[0] === '--sign');
}
