// The built package as an app uses it: imported by its name, through the exports of package.json, in plain Node without
// any bundler or transpiler. Checks QA as example A1 left it, revision 2, against its trust anchor and the proof of a
// charging station of epoch 2, and prints what it checked as JSON.
//
//   node tests/build/consumer.mjs <directory of the test vectors> <time>

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';

import { cbor as coseCbor } from '@vanaheimr/cose';
import { CborError } from '@vanaheimr/metrological-cbor';
import {
    POIError,
    TrustAnchor,
    decodeDeterministicCbor,
    parseJSON,
    verifyChargingStation,
    verifyVersion,
} from '@open-charging-cloud/wwcp-poi';

// A mixed-module consumer must recognize the cause of a strict decoding refusal from the built package.
const required = createRequire(import.meta.url)('@vanaheimr/metrological-cbor');
assert.equal(coseCbor, required.cbor);
assert.equal(required.CborError, CborError);
assert.deepEqual(decodeDeterministicCbor(Uint8Array.of(0x01)), required.cbor.int(1n));
assert.throws(
    () => decodeDeterministicCbor(Uint8Array.of(0x18, 0x01)),
    error => error instanceof POIError && error.cause instanceof required.CborError,
);

const [vectors, at] = process.argv.slice(2);
const read = name => readFileSync(join(vectors, name), 'utf8');

const version = verifyVersion(
    TrustAnchor.parse(read('published/QA-trustAnchor.txt')),
    parseJSON(read('published/QA-revision2.json')),
    parseJSON(read('published/QA-revision2-commit.json')),
    at,
);
const station = verifyChargingStation(
    TrustAnchor.parse(read('published/QA-trustAnchor-mldsa.txt')),
    parseJSON(read('proofs/QA-proof-station-DE_GEF_S1.json')),
    { at },
);

console.log(
    JSON.stringify({
        revision: version.commit.revision,
        signedBy: version.signedBy,
        station: station.chargingStation['@id'],
        model: station.manufacturer?.model?.['@id'],
        attestedBy: station.attestedBy,
    }),
);
