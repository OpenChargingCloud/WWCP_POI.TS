// Independent check for Node 26 with OpenSSL ML-DSA context support.
// No imports from the fixture generator, Noble, ChargyCore or the package under test.
import assert from 'node:assert/strict';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';

const read = file => JSON.parse(readFileSync(new URL('../vectors/composite/' + file, import.meta.url), 'utf8'));
const components = {
    44: [1312, 2420, '30820532300b06096086480165030403110382052100'],
    65: [1952, 3309, '308207b2300b0609608648016503040312038207a100'],
    87: [2592, 4627, '30820a32300b060960864801650304031303820a2100'],
};
const publicKey = (prefix, raw) =>
    createPublicKey({
        type: 'spki',
        format: 'der',
        key: Buffer.concat([Buffer.from(prefix, 'hex'), raw]),
    });

for (const { file, algorithm, canonicalId } of read('manifest.json').vectors) {
    const session = read(file);
    const spki = Buffer.from(session.publicKey, 'base64');
    assert.equal(createHash('sha256').update(spki).digest('hex'), canonicalId);

    const [keyBytes, signatureBytes, prefix] = components[algorithm.slice(5, 7)];
    const ec = algorithm.includes('ECDSA');
    const ed448 = algorithm.includes('Ed448');
    const classicalPrefix = ec
        ? '3076301006072a8648ce3d020106052b81040022036200'
        : ed448
          ? '3043300506032b6571033a00'
          : '302a300506032b6570032100';
    // Every selected SPKI has a 21-byte header including the unused-bits count.
    const pq = publicKey(prefix, spki.subarray(21, 21 + keyBytes));
    const traditional = publicKey(classicalPrefix, spki.subarray(21 + keyBytes));
    const context = Buffer.from('COMPSIG-' + algorithm);

    for (const doc of [session.ocmfBegin, session.ocmfEnd]) {
        const [format, payload, trailer] = doc.split('|');
        const { SA, SE, SD } = JSON.parse(trailer);
        assert.equal(format, 'OCMF');
        assert.equal(SA, algorithm);
        assert.equal(SE, 'base64');
        const signature = Buffer.from(SD, SE);
        const digest = createHash(ed448 ? 'shake256' : 'sha512', { outputLength: 64 })
            .update(payload)
            .digest();
        const message = Buffer.concat([Buffer.from('CompositeAlgorithmSignatures2025'), context, Buffer.of(0), digest]);
        assert.ok(verify(null, message, { key: pq, context }, signature.subarray(0, signatureBytes)), file + ' ML-DSA');
        assert.ok(verify(ec ? 'sha384' : null, message, traditional, signature.subarray(signatureBytes)), file + ' traditional');
    }
    console.log(algorithm, 'verified both OCMF readings with OpenSSL');
}
