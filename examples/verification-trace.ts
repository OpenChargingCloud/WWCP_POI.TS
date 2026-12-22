// Reproduce a witnessed historical assignment and a local revocation at the second reading.
// This checks the assignment only. ChargyCore verifies the OCMF signatures separately.
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import {
    check,
    KeyStatement,
    parseJSON,
    parseJSONObject,
    parseTrustedWitnesses,
    TrustAnchor,
    TrustContext,
    VerificationTrace,
    verifyHistoricalMeterEvidence,
    type JSONObject,
} from '../src/index.ts';

const read = (file: string): string => readFileSync(new URL('../tests/vectors/composite/' + file, import.meta.url), 'utf8');
const policy = JSON.parse(read('policy.json')) as {
    trustAnchor: string;
    trustedIdentityKeyIds: string[];
    historical: { requirePublication: boolean; requiredWitnesses: number; trustedWitnessesJSON: string };
};
const manifest = JSON.parse(read('manifest.json')) as {
    evaluatedAt: string;
    measurementTimes: [string, string];
    vectors: { algorithm: string; file: string; canonicalId: string; sha256: string }[];
};

const vector = manifest.vectors.find(item => item.algorithm === 'MLDSA65-ECDSA-P384-SHA512');
if (vector === undefined) throw new Error('Missing composite example');
const session = read(vector.file);
if (createHash('sha256').update(session).digest('hex') !== vector.sha256) throw new Error('Fixture digest mismatch');
const evidence = parseJSONObject(session)['poiEvidence'] as JSONObject;
const operator = (evidence['bootstrap'] as JSONObject)['keyStatement'] as JSONObject;
const revoked = process.argv.includes('--revoked');
const trace = new VerificationTrace();

const result = check(() => {
    const context = TrustContext.create(
        TrustAnchor.parse(policy.trustAnchor),
        KeyStatement.parse(operator['keyStatement']),
        {
            trustedIdentityKeyIds: policy.trustedIdentityKeyIds,
            at: manifest.evaluatedAt,
        },
        trace,
    );
    return verifyHistoricalMeterEvidence(
        context,
        evidence['historicalEvidence'] ?? null,
        {
            evseId: 'DE*POI*E1*1',
            meterSerialNumber: 'CHARGY-POI-METER-001',
            meterId: 'DE*POI*M1',
            signatureMethod: 'OCMF',
            keyFormat: 'spki-der',
            keyId: vector.canonicalId,
            keyAlgorithm: vector.algorithm,
            measurementTimes: manifest.measurementTimes.map(Date.parse),
        },
        {
            requirePublication: policy.historical.requirePublication,
            requiredWitnesses: policy.historical.requiredWitnesses,
            witnesses: parseTrustedWitnesses(parseJSON(policy.historical.trustedWitnessesJSON)),
            revocations: revoked ? [{ keyId: vector.canonicalId, invalidFrom: Date.parse(manifest.measurementTimes[1]) }] : [],
        },
        trace,
    );
});

// Never dump the full binding or the message of an exception into the diagnostic file.
console.log(
    JSON.stringify(
        {
            fixtureSHA256: vector.sha256,
            revoked,
            ok: result.ok,
            ...(!result.ok ? { reasonCode: result.reasonCode } : {}),
            trace,
        },
        null,
        2,
    ),
);
if (revoked ? result.ok || result.reasonCode !== 'METER_KEY_REVOKED' : !result.ok) process.exitCode = 1;
