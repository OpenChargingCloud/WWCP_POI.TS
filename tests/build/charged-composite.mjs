// Optional consumer check. Use a built ChargyCore checkout without writing into it.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { registerHooks } from 'node:module';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const dir = new URL('../vectors/composite/', import.meta.url);
const read = file => readFileSync(new URL(file, dir));
const { evaluatedAt, vectors } = JSON.parse(read('manifest.json'));
const policy = JSON.parse(read('policy.json'));
const bundle = new URL('../../dist/index.js', import.meta.url).href;
let used = false;
registerHooks({
    resolve(specifier, context, next) {
        if (specifier !== '@open-charging-cloud/wwcp-poi') return next(specifier, context);
        used = true;
        return { url: bundle, shortCircuit: true };
    },
});
const { createWWCPPOIEvidenceVerifier, createVerificationReport } = await import(
    pathToFileURL(resolve(process.argv[2], 'dist/node/index.js')).href
);
const meterKeyTrust = {
    association: 'historical-attestation',
    evaluatedAt: Date.parse(evaluatedAt),
    verifiers: [createWWCPPOIEvidenceVerifier(policy)],
};

for (const { file, algorithm, canonicalId } of vectors) {
    const report = async data => (await createVerificationReport([{ name: file, data }], { meterKeyTrust })).sessions[0];
    const session = await report(read(file));
    assert.ok(used, 'ChargyCore did not load the local WWCP/POI bundle');
    assert.equal(session.dimensions.signature, 'valid');
    assert.equal(session.dimensions.keyTrust, 'verified');
    const readings = session.measurements.flatMap(m => m.readings);
    assert.equal(readings.length, 2);
    for (const reading of readings) assert.equal(reading.ocmf.signatureAlgorithm, algorithm);
    for (const doc of session.dimensions.keyEvidence.documents) assert.equal(doc.sources[0].spkiSha256, canonicalId);

    // Keep the entire authenticated assignment intact. Break one half of the OCMF signature at a time.
    for (const position of [0, -1]) {
        const input = JSON.parse(read(file));
        const [prefix, payload, trailer] = input.ocmfBegin.split('|');
        const signature = JSON.parse(trailer);
        const bytes = Buffer.from(signature.SD, 'base64');
        bytes[position === 0 ? 0 : bytes.length - 1] ^= 1;
        signature.SD = bytes.toString('base64');
        input.ocmfBegin = [prefix, payload, JSON.stringify(signature)].join('|');
        const changed = await report(Buffer.from(JSON.stringify(input)));
        assert.notEqual(changed.dimensions.signature, 'valid');
    }
    console.log(algorithm, session.dimensions.signature, session.dimensions.keyTrust, canonicalId);
}
