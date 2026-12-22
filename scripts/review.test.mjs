import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import test from 'node:test';
import { loadAudit, validate } from './audit.mjs';
import { assertValidSignature, releaseKey, signArchive, signingKey, verifyArchive } from './audit-signature.mjs';
import { checkBoundary, inspectModule } from './boundary.mjs';
import { differences } from './reproduce-build.mjs';
import { reviewSpecification, specificationInputs } from './specification.mjs';

test('the offline baseline is pinned, covers every heading and partitions the entire text', () => {
    const { requirements } = loadAudit();
    const input = specificationInputs();
    const result = reviewSpecification(requirements, input);
    assert.equal(result.sections, 77);
    assert.equal(result.markers.length, 379);
    assert.equal(result.blocks[0].from, 1);
    assert.equal(result.blocks.at(-1).to, 3824);
    for (const marker of result.markers)
        assert.equal(result.blocks.filter(row => row.from <= marker.line && marker.line <= row.to).length, 1);
    input.bytes[0] ^= 1;
    assert.throws(() => reviewSpecification(requirements, input), /pinned baseline/);
    input.bytes[0] ^= 1;
    input.ranges.splice(1, 1);
    assert.throws(() => reviewSpecification(requirements, input), /Missing specification heading/);
});

test('a clause cannot silently lose its reverse mapping or borrow a different vector', () => {
    const data = loadAudit();
    data.requirements[0].source = 'WWCP/POI 14.14';
    assert.throws(() => validate(data), /reverse reference/);
    const changed = loadAudit();
    const row = changed.matrix.find(r => r.id === 'REQ-RECOVERY-001');
    row.negative = row.positive;
    assert.throws(() => validate(changed), /wrong vector outcome/);
});

test('distribution comparison identifies changed, missing and additional files', () => {
    assert.deepEqual(differences({ a: '1', b: '2' }, { b: '2', a: '1' }), []);
    assert.deepEqual(differences({ a: '1', b: '2' }, { b: '3', c: '4' }), [
        { path: 'a', first: '1', second: null },
        { path: 'b', first: '2', second: '3' },
        { path: 'c', first: null, second: '4' },
    ]);
});

test('the reviewed graph isolates transport, including re-exports and type imports', () => {
    const graph = checkBoundary();
    assert.equal(graph.modules.length, graph.files.length);
    assert.equal(graph.modules.find(m => m.file === 'src/client.ts').role, 'transport');
    for (const text of [
        "import { POIClient } from '../client.ts';",
        "export * from '../index.ts';",
        "import type { Fetch } from '../client.ts';",
        "import fs from 'node:fs';",
        "import '../../tests/helpers.ts';",
        "import('external');",
        "require('fs');",
        "fetch('url');",
        "globalThis['fetch']('url');",
        "new WebSocket('url');",
    ])
        assert.throws(() => inspectModule('src/verifier/example.ts', text), /separation/);
    assert.throws(() => inspectModule('src/index.ts', 'doSomething();'), /only re-export/);
});

test('require one valid pinned signer and refuse drafts, expired or ambiguous signatures', () => {
    const key = 'A'.repeat(40);
    const good = '[GNUPG:] VALIDSIG ' + key + ' 2026-01-01';
    assertValidSignature(good, key.toLowerCase());
    assert.throws(() => releaseKey('HEAD', true), /draft/);
    assert.throws(() => signingKey('12345678'), /fingerprint/);
    assert.throws(() => assertValidSignature(good, 'B'.repeat(40)), /unexpected/);
    for (const bad of [good, '[GNUPG:] EXPKEYSIG abc', '[GNUPG:] REVKEYSIG abc', '[GNUPG:] BADSIG abc'])
        assert.throws(() => assertValidSignature(good + '\n' + bad, key), /unexpected/);
    assert.throws(() => assertValidSignature('[GNUPG:] GOODSIG 1234 Example', key), /unexpected/);
});

test(
    'detached GnuPG verification rejects different bytes and a different signer pin',
    { skip: process.env.WWCP_TEST_GPG !== '1' },
    t => {
        const parent = resolve(tmpdir());
        const home = mkdtempSync(join(parent, 'poi-gpg-'));
        const original = process.env.GNUPGHOME;
        process.env.GNUPGHOME = home;
        t.after(() => {
            if (original === undefined) delete process.env.GNUPGHOME;
            else process.env.GNUPGHOME = original;
            assert.equal(dirname(home), parent);
            rmSync(home, { recursive: true, force: true });
        });
        execFileSync('gpg', [
            '--batch',
            '--pinentry-mode',
            'loopback',
            '--passphrase',
            '',
            '--quick-generate-key',
            'WWCP audit test <test@example.invalid>',
            'ed25519',
            'sign',
            '1d',
        ]);
        const listing = execFileSync('gpg', ['--with-colons', '--list-secret-keys'], { encoding: 'utf8' });
        const key = listing
            .split('\n')
            .find(line => line.startsWith('fpr:'))
            .split(':')[9];
        const archive = join(home, 'test.tar.gz');
        writeFileSync(archive, 'fixture');
        signArchive(archive, key);
        verifyArchive(archive, key);
        assert.throws(() => verifyArchive(archive, 'A'.repeat(40)), /unexpected/);
        writeFileSync(archive, 'changed');
        assert.throws(() => verifyArchive(archive, key));
    },
);
