// Standalone integrity check. Uses only Node built-ins and never executes the enclosed project.
import { createHash } from 'node:crypto';
import { lstatSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

export const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

export function inventory(root, prefix = '') {
    const paths = [];
    for (const entry of readdirSync(join(root, prefix), { withFileTypes: true })) {
        const path = prefix + entry.name;
        if (/[\r\n\\]/.test(path)) throw new Error('Unsupported file name ' + path);
        if (entry.isDirectory()) paths.push(...inventory(root, path + '/'));
        else if (entry.isFile()) paths.push(path);
        else throw new Error('Expected regular file or directory at ' + path);
    }
    return paths.sort();
}

export function manifest(root, paths) {
    return paths
        .map(path => {
            const file = join(root, path);
            if (!lstatSync(file).isFile()) throw new Error('Expected regular file at ' + file);
            return sha256(readFileSync(file)) + '  ' + path + '\n';
        })
        .join('');
}

const originalFiles = [
    'README.md',
    'revision.json',
    'source/package-lock.json',
    'source/docs/audit/traceability.md',
    'reports/requirements.json',
    'reports/sbom.cdx.json',
    'reports/node.json',
    'reports/bundle.json',
    'reports/browser.json',
    'reports/benchmark.json',
    'reports/accepted.json',
    'reports/revoked.json',
    'reports/openssl.txt',
    'reports/installed.json',
    'reports/coverage.json',
    'reports/vectors.sha256',
    'source.sha256',
    'dist/index.js',
];
export const requiredFiles = [
    ...originalFiles,
    'source/docs/audit/SPECIFICATION.md',
    'source/docs/audit/specification-review.md',
    'reports/reproducibility.json',
    'reports/software-boundary.json',
];

export function verify(root, expectedDigest) {
    const files = inventory(root).filter(path => path !== 'SHA256SUMS');
    if (!files.includes('revision.json')) throw new Error('Missing audit file revision.json');
    const { format } = JSON.parse(readFileSync(join(root, 'revision.json'), 'utf8'));
    if (format !== 1 && format !== 2) throw new Error('Unsupported audit format');
    for (const required of format === 1 ? originalFiles : requiredFiles) {
        if (!files.includes(required)) throw new Error('Missing audit file ' + required);
    }
    const supplied = readFileSync(join(root, 'SHA256SUMS'), 'utf8');
    const digest = sha256(supplied);
    if (expectedDigest !== undefined && expectedDigest !== digest) throw new Error('Unexpected SHA256SUMS digest');
    // Reconstruct from the actual directory. Never resolve a path supplied by a manifest.
    const actual = manifest(root, files);
    if (supplied !== actual) {
        const lines = supplied.split('\n');
        const index = actual.split('\n').findIndex((line, i) => line !== lines[i]);
        throw new Error('Manifest mismatch near ' + (files[index] ?? 'end of manifest'));
    }
    return { files: files.length, digest };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
    if (process.argv.length < 3 || process.argv.length > 4)
        throw new Error('Usage: node scripts/verify-audit.mjs <directory> [trusted-manifest-sha256]');
    const { files, digest } = verify(process.argv[2], process.argv[3]);
    console.log(files + ' files verified. SHA256SUMS digest ' + digest);
}
