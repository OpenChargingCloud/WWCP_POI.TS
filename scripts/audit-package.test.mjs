import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import test from 'node:test';
import { inventory, manifest, requiredFiles, sha256, verify } from './verify-audit.mjs';

const parent = resolve(import.meta.dirname, '../artifacts');

function fixture(t) {
    mkdirSync(parent, { recursive: true });
    const root = mkdtempSync(join(parent, 'manifest-test-'));
    t.after(() => {
        assert.equal(dirname(root), parent);
        rmSync(root, { recursive: true, force: true });
    });
    for (const path of requiredFiles) {
        mkdirSync(dirname(join(root, path)), { recursive: true });
        writeFileSync(join(root, path), path === 'revision.json' ? JSON.stringify({ format: 2 }) : path);
    }
    const hashes = manifest(root, inventory(root));
    writeFileSync(join(root, 'SHA256SUMS'), hashes);
    return { root, hashes };
}

test('checks a complete file set and an independently provided digest', t => {
    const { root, hashes } = fixture(t);
    assert.equal(verify(root, sha256(hashes)).files, requiredFiles.length);
    assert.throws(() => verify(root, '0'.repeat(64)), /Unexpected SHA256SUMS/);
});

test('requires rebuild evidence in format 2 and accepts legacy format 1', t => {
    const { root } = fixture(t);
    unlinkSync(join(root, 'reports/reproducibility.json'));
    assert.throws(() => verify(root), /Missing audit file reports\/reproducibility/);
    writeFileSync(join(root, 'revision.json'), JSON.stringify({ format: 1 }));
    const hashes = manifest(
        root,
        inventory(root).filter(path => path !== 'SHA256SUMS'),
    );
    writeFileSync(join(root, 'SHA256SUMS'), hashes);
    assert.equal(verify(root, sha256(hashes)).files, requiredFiles.length - 1);
    writeFileSync(join(root, 'revision.json'), JSON.stringify({ format: 3 }));
    assert.throws(() => verify(root), /Unsupported audit format/);
});

test('rejects edited and extra files, even when the changed file was not a report', t => {
    const { root } = fixture(t);
    writeFileSync(join(root, 'extra.txt'), 'extra');
    assert.throws(() => verify(root), /Manifest mismatch/);
    unlinkSync(join(root, 'extra.txt'));
    writeFileSync(join(root, 'dist/index.js'), 'changed');
    assert.throws(() => verify(root), /Manifest mismatch/);
});

test('fails on missing required evidence and cannot follow supplied manifest paths', t => {
    const { root, hashes } = fixture(t);
    writeFileSync(join(root, 'SHA256SUMS'), hashes + '0'.repeat(64) + '  ../unrelated\n');
    assert.throws(() => verify(root), /Manifest mismatch/);
    unlinkSync(join(root, 'reports/node.json'));
    assert.throws(() => verify(root), /Missing audit file/);
});
