import { createHash, createPrivateKey, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, expect, test } from 'vitest';
import { VerificationBudget, VerificationTrace, Attestation, ChargingStationProof, KeyStatement, TrustAnchor, TrustContext, etagToJSON,
    parseJSON, parseMeasurementPublicKey, parseTrustedWitnesses, verifyHistoricalMeterEvidence, verifyMeterKey } from '../../dist/index.js';

const read = file => readFileSync(new URL('../vectors/composite/' + file, import.meta.url), 'utf8');
const { vectors, evaluatedAt, measurementTimes } = JSON.parse(read('manifest.json'));
const policy = JSON.parse(read('policy.json'));
const anchor = TrustAnchor.parse(policy.trustAnchor);
const options = { requirePublication: true, requiredWitnesses: 1,
    witnesses: parseTrustedWitnesses(parseJSON(policy.historical.trustedWitnessesJSON)) };
const request = { evseId: 'DE*POI*E1*1', meterSerialNumber: 'CHARGY-POI-METER-001', meterId: 'DE*POI*M1',
    keyFormat: 'spki-der', signatureMethod: 'OCMF', measurementTimes: measurementTimes.map(Date.parse) };

function load(vector) {
    const { poiEvidence, publicKey } = parseJSON(read(vector.file));
    const history = poiEvidence.historicalEvidence;
    const version = history.versions[0];
    const proof = version.chargingStationProof;
    const leaf = proof.roamingNetwork.chargingStationOperators[0].chargingPools[0].chargingStations['@leaves'][0];
    const station = leaf['@entity'];
    const meter = station.EVSEs[0].energyMeter;
    const trust = (operator, at) => TrustContext.create(anchor, KeyStatement.parse(operator.keyStatement),
        { trustedIdentityKeyIds: policy.trustedIdentityKeyIds, at });
    return { history, version, proof, leaf, station, meter, publicKey,
        current: trust(poiEvidence.bootstrap.keyStatement, evaluatedAt),
        snapshot: trust(proof.roamingNetwork.operator, request.measurementTimes[0]) };
}

// Issue fresh test attestations after deliberate policy/assignment changes.
// These synthetic observations make no publication claim.
function attest({ proof, version }, interval = {}) {
    delete version.commitProof;
    delete version.checkpoints;
    const root = ChargingStationProof.parse(proof).calculate().eTag;
    proof.commitId = createHash('sha256').update(root.digest).digest('hex');
    for (const [i, attestation] of proof.attestations.entries()) {
        Object.assign(attestation, interval, { commitId: proof.commitId, eTag: etagToJSON(root) });
        const key = createPrivateKey({ format: 'der', type: 'pkcs8',
            key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32, 71 + i)]) });
        attestation.value = sign(null, Attestation.parse(attestation).signingBytes(), key).toString('base64');
    }
}

describe.each(vectors)('$algorithm meter evidence through the published API', vector => {
    test('binds both original measurement times to the witnessed commit and full SPKI', () => {
        const { current, snapshot, history, proof, publicKey } = load(vector);
        const selection = { ...request, keyId: vector.canonicalId, keyAlgorithm: vector.algorithm };
        const key = verifyMeterKey(snapshot, proof, selection).key;
        expect(key).toMatchObject({ algorithm: vector.algorithm, id: vector.canonicalId, canonicalId: vector.canonicalId,
            value: publicKey, encodings: ['SubjectPublicKeyInfo', 'DER', 'base64'] });
        expect(() => verifyMeterKey(snapshot, proof, { ...selection, keyAlgorithm: 'EdDSA-Ed25519' })).toThrow(/algorithm/);
        const budget = new VerificationBudget();
        const result = budget.run(() => verifyHistoricalMeterEvidence(current, history, selection, options));
        expect(budget.usage.meterCandidates).toBe(2);
        expect(budget.usage.signatureCacheHits).toBeGreaterThan(0);
        expect(budget.usage.materialCacheHits).toBeGreaterThan(0);
        expect(result.versions).toEqual([{ commitId: proof.commitId, checkpointId: history.versions[0].commitProof.checkpointId,
            publication: 'witnessed-checkpoint', witnessedBy: ['CHARGY-DEMO-WITNESS'] }]);
        expect(result.bindings.map(b => b.key)).toEqual([key, key]);
        expect(result.bindings.map(b => b.evidence.measurementTimes)).toEqual(request.measurementTimes.map(t => [t]));
        expect(result.bindings[0].evidence.historicalStatementDigest).not.toBe(current.keyStatementDigest);
        expect(() => verifyHistoricalMeterEvidence(current, history, { ...request, keyAlgorithm: 'ML-DSA-65' })).toThrow(/algorithm/);
    });

    test('rejects altered station and commit paths, missing quorum, revocation and expired coverage', () => {
        const { current, history, proof, leaf, version } = load(vector);
        const check = (overrides = {}, selection = request) =>
            verifyHistoricalMeterEvidence(current, history, selection, { ...options, ...overrides });
        expect(() => check({ witnesses: [] })).toThrow(/quorum/);
        expect(() => check({ revocations: [{ keyId: proof.attestations[0].keyId, invalidFrom: 0 }] })).toThrow(/coverage/);
        const revocation = { keyId: vector.canonicalId, invalidFrom: request.measurementTimes[1] };
        expect(() => check({ revocations: [revocation] })).toThrow(/coverage/);
        expect(check({ revocations: [revocation] }, { ...request, measurementTimes: request.measurementTimes.slice(0, 1) }).bindings).toHaveLength(1);
        expect(() => check({}, { ...request, measurementTimes: [Date.parse(proof.attestations[0].validUntil) + 1] })).toThrow(/coverage/);
        version.commitProof['@auditPath'].push('ff'.repeat(32));
        expect(() => check()).toThrow();
        version.commitProof['@auditPath'].pop();
        leaf['@auditPath'][0] = 'ff'.repeat(32);
        expect(() => check()).toThrow(/coverage/);
    });
});

function identified(bytes) {
    return { '@id': createHash('sha256').update(bytes).digest('hex'), key: bytes.toString('base64') };
}

test('two explicitly authorized single keys never grant composite authority or vice versa', () => {
    const state = load(vectors[0]);
    const raw = Buffer.from(state.publicKey, 'base64').subarray(21);
    const pq = identified(Buffer.concat([Buffer.from('30820532300b06096086480165030403110382052100', 'hex'), raw.subarray(0, 1312)]));
    const ed = identified(Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), raw.subarray(1312)]));
    const select = keyId => verifyMeterKey(state.snapshot, state.proof, { ...request, keyId });
    for (const single of [ed, pq]) expect(() => select(single['@id'])).toThrow();
    state.meter.publicKeys = [ed, pq].sort((a, b) => a['@id'].localeCompare(b['@id']));
    attest(state);
    expect(select(ed['@id']).key.algorithm).toBe('EdDSA-Ed25519');
    expect(select(pq['@id']).key.algorithm).toBe('ML-DSA-44');
    expect(() => select(vectors[0].canonicalId)).toThrow(/exactly one/);
    expect(() => verifyHistoricalMeterEvidence(state.current, state.history,
        { ...request, keyAlgorithm: vectors[0].algorithm })).toThrow(/coverage/);
});

test('component reuse yields a different identity and cannot replace a signed assignment', () => {
    const state = load(vectors[0]);
    const original = Buffer.from(state.publicKey, 'base64');
    const other = Buffer.from(load(vectors[2]).publicKey, 'base64');
    for (const changed of [Buffer.concat([original.subarray(0, -32), other.subarray(-32)]),
                           Buffer.concat([other.subarray(0, -32), original.subarray(-32)])]) {
        const replacement = identified(changed);
        const key = parseMeasurementPublicKey(replacement, 'spki-der');
        expect(key.canonicalId).not.toBe(vectors[0].canonicalId);
        expect(key.canonicalId).not.toBe(vectors[2].canonicalId);
        state.meter.publicKeys = [replacement];
        expect(() => verifyMeterKey(state.snapshot, state.proof, request)).toThrow();
    }
});

test('rotation follows signed intervals, overlap conflicts even with a profile pin', () => {
    const first = load(vectors[0]);
    const second = load(vectors[1]);
    first.history.versions.push(second.version);
    const check = selection => verifyHistoricalMeterEvidence(first.current, first.history, selection);
    expect(() => check(request)).toThrow(/Conflicting/);
    expect(() => check({ ...request, keyAlgorithm: vectors[0].algorithm })).toThrow(/Conflicting/);
    attest(first, { validUntil: '2026-06-01T10:14:59.999Z' });
    attest(second, { signedAt: '2026-06-01T10:15:00.000Z' });
    const trace = new VerificationTrace();
    const result = verifyHistoricalMeterEvidence(first.current, first.history, request, {}, trace);
    expect(result.bindings.map(b => b.key.id)).toEqual(vectors.slice(0, 2).map(v => v.canonicalId));
    expect(result).toEqual(check(request));
    expect(trace.steps[0].result).toBe('valid');
    const attempts = trace.steps[0].children.filter(step => step.id === 'meter.candidate');
    expect(attempts.map(step => step.result)).toEqual(['valid', 'invalid', 'invalid', 'valid']);
    expect(attempts[1].commitId).toBe(second.proof.commitId);
    expect(() => check({ ...request, keyId: vectors[0].canonicalId })).toThrow(/coverage/);
});

test('station meter and station signer use only their own explicitly selected identity', () => {
    const state = load(vectors[0]);
    state.station.energyMeters = [{ ...state.meter, '@id': 'DE*POI*SM1', serialNumber: 'SM1',
        publicKeys: load(vectors[1]).meter.publicKeys }];
    Object.assign(state.station, { serialNumber: 'S1', signatureMethods: ['OCMF'], publicKeys: load(vectors[2]).meter.publicKeys });
    attest(state);
    for (const [meterSource, meterId, meterSerialNumber, vector] of [
        ['station-meter', 'DE*POI*SM1', 'SM1', vectors[1]], ['charging-station', 'DE*POI*S1', 'S1', vectors[2]]
    ]) {
        const selection = { ...request, meterSource, meterId, meterSerialNumber };
        expect(verifyMeterKey(state.snapshot, state.proof, selection).key.id).toBe(vector.canonicalId);
        expect(verifyHistoricalMeterEvidence(state.current, state.history, selection).bindings[0].key.id).toBe(vector.canonicalId);
        expect(() => verifyMeterKey(state.snapshot, state.proof, { ...selection, keyId: vectors[0].canonicalId })).toThrow();
    }
});
