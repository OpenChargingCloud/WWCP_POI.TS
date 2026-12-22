// An external reviewer supplies the full trusted signing-key fingerprint independently.
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, writeFileSync } from 'node:fs';
import { delimiter, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

export function signingKey(value) {
    if (!/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i.test(value ?? ''))
        throw new Error('Provide the full OpenPGP signing key fingerprint');
    return value.toUpperCase();
}

function gpg() {
    // A Git Bash user may have GnuPG on PATH only in the interactive shell.
    if (process.platform !== 'win32') return 'gpg';
    for (const dir of (process.env.PATH ?? '').split(delimiter)) {
        const path = join(dir, 'gpg.exe');
        if (existsSync(path)) return path;
    }
    return join(process.env.ProgramFiles ?? 'C:\\Program Files', 'Git', 'usr', 'bin', 'gpg.exe');
}

export function assertValidSignature(status, expected) {
    const records = status.split(/\r?\n/).filter(line => line.startsWith('[GNUPG:] '));
    const valid = records.filter(line => line.startsWith('[GNUPG:] VALIDSIG '));
    if (
        records.some(line =>
            /^\[GNUPG:\] (?:BADSIG|ERRSIG|EXPSIG|EXPKEYSIG|REVKEYSIG|KEYEXPIRED|SIGEXPIRED|NO_PUBKEY|FAILURE)\b/.test(line),
        ) ||
        valid.length !== 1 ||
        valid[0].split(' ')[2] !== signingKey(expected)
    )
        throw new Error('Missing, ambiguous, expired, revoked or unexpected OpenPGP signature');
}

export function verifyArchive(file, fingerprint, signature) {
    const archive = resolve(file);
    const key = signingKey(fingerprint);
    const status = execFileSync(
        gpg(),
        [
            '--no-options',
            '--batch',
            '--no-auto-key-retrieve',
            '--status-fd=1',
            '--verify',
            signature ? '-' : archive + '.asc',
            archive,
        ],
        { input: signature, encoding: 'utf8', stdio: ['pipe', 'pipe', 'inherit'] },
    );
    assertValidSignature(status, key);
    console.log('Verified archive signature from ' + key);
}

export function releaseKey(commit, dirty) {
    if (dirty) throw new Error('Refusing to sign draft evidence');
    const git = (...args) => execFileSync('git', args, { encoding: 'utf8' }).trim();
    const key = signingKey(git('config', 'user.signingkey'));
    git('verify-commit', commit);
    if (git('show', '-s', '--format=%GF', commit) !== key)
        throw new Error('Commit signature does not match configured signing key');
    return key;
}

export function signArchive(file, fingerprint) {
    const archive = resolve(file);
    const key = signingKey(fingerprint);
    const result = spawnSync(
        gpg(),
        [
            '--no-options',
            '--armor',
            '--detach-sign',
            '--local-user',
            key + '!',
            '--digest-algo',
            'SHA256',
            '--output',
            '-',
            archive,
        ],
        { stdio: ['inherit', 'pipe', 'inherit'] },
    );
    if (result.error) throw result.error;
    if (result.status !== 0 || !result.stdout.length) throw new Error('OpenPGP signing failed');
    verifyArchive(archive, key, result.stdout);
    writeFileSync(archive + '.asc', result.stdout, { flag: 'wx' });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
    if (process.argv.length !== 4)
        throw new Error('Usage: node scripts/audit-signature.mjs <archive> <trusted-signing-fingerprint>');
    verifyArchive(process.argv[2], process.argv[3]);
}
