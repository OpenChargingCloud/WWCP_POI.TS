// Compare the bytes before publishing. The review report itself is host-specific.
import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { inventory, manifest, sha256 } from './verify-audit.mjs';

const root = resolve(import.meta.dirname, '..');
const artifacts = join(root, 'artifacts');
const inputs = () =>
    [
        'package.json',
        'package-lock.json',
        'tsconfig.json',
        'tsconfig.build.json',
        'tsup.config.ts',
        'README.md',
        'CHANGELOG.md',
        'LICENSE',
        ...inventory(root, 'src/'),
    ].sort();

function hashes(dir, paths) {
    return Object.fromEntries(paths.map(path => [path, sha256(readFileSync(join(dir, path)))]));
}

export function differences(first, second) {
    const paths = new Set([...Object.keys(first), ...Object.keys(second)]);
    return [...paths]
        .sort()
        .filter(path => first[path] !== second[path])
        .map(path => ({
            path,
            first: first[path] ?? null,
            second: second[path] ?? null,
        }));
}

function npm(cwd, args) {
    return execFileSync(process.execPath, [process.env.npm_execpath, ...args], {
        cwd,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'inherit'],
        maxBuffer: 8 * 1024 * 1024,
        env: { ...process.env, TZ: 'UTC', npm_config_offline: 'true', npm_config_update_notifier: 'false' },
    });
}

function build(cwd, files, digest) {
    for (const file of files) {
        mkdirSync(dirname(join(cwd, file)), { recursive: true });
        copyFileSync(join(root, file), join(cwd, file));
    }
    npm(cwd, ['ci', '--offline', '--ignore-scripts', '--no-audit', '--no-fund']);
    npm(cwd, ['run', 'build']);
    const result = JSON.parse(npm(cwd, ['pack', '--json', '--ignore-scripts', '--cache', join(cwd, '.pack-cache')]));
    const [packed] = Object.values(result);
    const paths = packed.files.map(item => item.path.replaceAll('\\', '/')).sort();
    const expected = [...inventory(cwd, 'dist/'), 'package.json', 'README.md', 'CHANGELOG.md', 'LICENSE'].sort();
    if (
        JSON.stringify(paths) !== JSON.stringify(expected) ||
        !paths.includes('dist/index.js') ||
        !paths.includes('dist/index.d.ts') ||
        !paths.includes('dist/index.js.map')
    )
        throw new Error('Unexpected package contents in ' + cwd);
    if (sha256(manifest(cwd, files)) !== digest) throw new Error('Build inputs changed during reproduction');
    return { files: hashes(cwd, paths), archive: sha256(readFileSync(join(cwd, packed.filename))) };
}

export function reproduce(reportFile, againstDist = false) {
    if (!process.env.npm_execpath) throw new Error('Use npm run build:reproduce');
    mkdirSync(artifacts, { recursive: true });
    writeFileSync(reportFile, JSON.stringify({ format: 1, identical: false, incomplete: true }) + '\n');
    const files = inputs();
    const digest = sha256(manifest(root, files));
    const temp = mkdtempSync(join(artifacts, 'rebuild-'));
    if (dirname(temp) !== artifacts) throw new Error('Unexpected workspace location');
    try {
        const builds = ['first', 'second/independent'].map(path => {
            console.log('Rebuilding ' + path + ' from locked dependencies');
            return build(join(temp, path), files, digest);
        });
        if (sha256(manifest(root, inputs())) !== digest) throw new Error('Checkout inputs changed during reproduction');
        const diff = differences(builds[0].files, builds[1].files);
        const archivesMatch = builds[0].archive === builds[1].archive;
        const localDiff = againstDist
            ? differences(
                  builds[0].files,
                  hashes(root, [...inventory(root, 'dist/'), 'package.json', 'README.md', 'CHANGELOG.md', 'LICENSE']),
              )
            : [];
        const identical = !diff.length && archivesMatch && !localDiff.length;
        const report = {
            format: 1,
            node: process.version,
            npm: npm(root, ['--version']).trim(),
            platform: process.platform,
            architecture: process.arch,
            inputSHA256: digest,
            lockSHA256: sha256(readFileSync(join(root, 'package-lock.json'))),
            builds,
            againstDist,
            diff,
            archivesMatch,
            localDiff,
            identical,
        };
        writeFileSync(reportFile, JSON.stringify(report, null, 2) + '\n');
        if (!identical)
            throw new Error(
                'Reproduction failed at ' + (diff[0]?.path ?? localDiff[0]?.path ?? 'npm archive') + '. Inspect ' + reportFile,
            );
        console.log(Object.keys(builds[0].files).length + ' identical files. npm archive SHA-256 ' + builds[0].archive);
        return report;
    } finally {
        rmSync(temp, { recursive: true, force: true, maxRetries: 3 });
    }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
    const args = process.argv.slice(2);
    if (args.length && (args.length !== 1 || args[0] !== '--against-dist'))
        throw new Error('Usage: npm run build:reproduce [-- --against-dist]');
    reproduce(join(artifacts, 'reproducibility.json'), args.length === 1);
}
