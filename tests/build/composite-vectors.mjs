// Public, deterministic TEST keys only. Rebuild the full network before pruning it.
// Run with tsx. The default compares bytes, --write replaces the fixtures.
import assert from 'node:assert/strict';
import { createHash, createPrivateKey, sign } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { CoseCurves, CoseKey } from '@vanaheimr/cose';
import { ed25519 } from '@noble/curves/ed25519.js';
import { ed448 } from '@noble/curves/ed448.js';
import { p384 } from '@noble/curves/nist.js';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import {
    Attestation,
    Checkpoint,
    Commit,
    COMMIT_CONTEXT,
    RoamingNetwork,
    SigningKeyCertificate,
    auditPath,
    canonicalJSONBytes,
    commitsRoot,
    entityDigest,
    etagToJSON,
    parseJSONObject,
    toHex,
} from '../../src/index.ts';

const dir = new URL('../vectors/composite/', import.meta.url);
const write = process.argv.includes('--write');
if (write) mkdirSync(dir, { recursive: true });
function output(name, document) {
    const data = JSON.stringify(document, null, 2) + '\n';
    const file = new URL(name, dir);
    if (write) writeFileSync(file, data);
    else assert.ok(readFileSync(file, 'utf8') === data, 'Vector differs: ' + name);
}
const input = name => JSON.parse(readFileSync(new URL('../' + name + '.json', dir), 'utf8'));
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const profiles = [
    [39, 'MLDSA44-Ed25519-SHA512', ml_dsa44, ed25519],
    [46, 'MLDSA65-ECDSA-P384-SHA512', ml_dsa65, p384],
    [48, 'MLDSA65-Ed25519-SHA512', ml_dsa65, ed25519],
    [49, 'MLDSA87-ECDSA-P384-SHA512', ml_dsa87, p384],
    [51, 'MLDSA87-Ed448-SHAKE256', ml_dsa87, ed448],
];

function meter(oid, algorithm, pq, curve) {
    const pair = pq.keygen(Buffer.alloc(32, oid));
    const secret = Buffer.alloc(curve === ed448 ? 57 : curve === p384 ? 48 : 32, oid + 64);
    const raw = Buffer.concat([pair.publicKey, curve === p384 ? curve.getPublicKey(secret, false) : curve.getPublicKey(secret)]);
    const length = n => Buffer.of(0x82, n >> 8, n & 255);
    const spki = Buffer.concat([
        Buffer.of(48),
        length(raw.length + 17),
        Buffer.from('300a06082b060105050706', 'hex'),
        Buffer.of(oid, 3),
        length(raw.length + 1),
        Buffer.of(0),
        raw,
    ]);
    const context = Buffer.from('COMPSIG-' + algorithm);
    return {
        key: { '@id': sha256(spki), key: spki.toString('base64') },
        ocmf(original) {
            const payload = original.split('|')[1];
            const hash = curve === ed448 ? createHash('shake256', { outputLength: 64 }) : createHash('sha512');
            const message = Buffer.concat([
                Buffer.from('CompositeAlgorithmSignatures2025'),
                context,
                Buffer.of(0),
                hash.update(payload).digest(),
            ]);
            const signature = Buffer.concat([
                pq.sign(message, pair.secretKey, { context, extraEntropy: false }),
                curve === p384
                    ? curve.sign(message, secret, { format: 'der', extraEntropy: false })
                    : curve.sign(message, secret),
            ]);
            return 'OCMF|' + payload + '|' + JSON.stringify({ SA: algorithm, SE: 'base64', SD: signature.toString('base64') });
        },
    };
}

function demoKey(seed) {
    const key = CoseKey.fromOkpPrivateKey(CoseCurves.Ed25519, Buffer.alloc(32, seed)).publicKey();
    return { '@id': toHex(key.thumbprint()), key: Buffer.from(key.toBytes()).toString('base64') };
}

function signDemo(seed, bytes) {
    const key = createPrivateKey({
        format: 'der',
        type: 'pkcs8',
        key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32, seed)]),
    });
    return sign(null, bytes, key).toString('base64');
}

const witnesses = input('history-witnesses');
Object.assign(witnesses[0].key, demoKey(77));
const { bootstrap } = input('history-session').poiEvidence;
output('policy.json', {
    trustAnchor: bootstrap.trustAnchor,
    trustedIdentityKeyIds: bootstrap.keyStatement.identityKeys.map(k => k['@id']),
    historical: { requirePublication: true, requiredWitnesses: 1, trustedWitnessesJSON: JSON.stringify(witnesses) },
});

function pool(network) {
    return network.chargingStationOperators[0].chargingPools[0];
}

function makeVersion(version, key) {
    const {
        chargingStationProof: proof,
        commitProof,
        checkpoints: [{ checkpoint }],
    } = version;
    const network = proof.roamingNetwork;
    // Keep the original, short-lived historical statement. Certify separate test signers.
    for (const [i, cert] of network.operator.signingKeyCertificates.entries()) {
        Object.assign(cert.signingKey, demoKey(71 + i));
        cert.value = signDemo(41 + 2 * i, SigningKeyCertificate.parse(cert).signingBytes());
        proof.attestations[i].keyId = cert.signingKey['@id'];
    }
    const station = pool(network).chargingStations['@leaves'][0]['@entity'];
    delete station.address;
    station.EVSEs[0].currentTypes = ['AC_ThreePhases'];
    station.EVSEs[0].energyMeter.publicKeys = [key];
    const sibling = structuredClone(station);
    sibling['@id'] = 'DE*POI*S2';
    sibling.EVSEs[0]['@id'] = 'DE*POI*E2*1';
    delete sibling.EVSEs[0].energyMeter;
    pool(network).chargingStations = [station, sibling];

    const full = RoamingNetwork.parse(parseJSONObject(JSON.stringify(network)));
    const eTags = full.eTags().map(tag => etagToJSON(tag));
    // Epoch one omits epoch and profiles on the wire.
    const genesis = { '@context': COMMIT_CONTEXT, roamingNetworkId: full.id, revision: 0, eTags };
    const commit = Commit.parse({ '@id': sha256(canonicalJSONBytes(genesis)), ...genesis });
    const stations = pool(full.effectiveContent).chargingStations;
    const digests = stations.map(item => entityDigest(item, 'chargingStation', 'sha256'));
    pool(network).chargingStations = {
        '@size': stations.length,
        '@leaves': [{ '@index': 0, '@auditPath': auditPath('sha256', digests, 0).map(toHex), '@entity': station }],
    };
    proof.commitId = commit.id;
    for (const [i, attestation] of proof.attestations.entries()) {
        attestation.commitId = commit.id;
        attestation.eTag = etagToJSON(full.effectiveTreeETag('sha256'));
        attestation.value = signDemo(71 + i, Attestation.parse(attestation).signingBytes());
    }

    commitProof.leaf = commit.checkpointLeaf();
    checkpoint.commitId = commit.id;
    checkpoint.eTags = eTags;
    checkpoint.commits['@merkleRoot'] = toHex(commitsRoot([commit], 'sha256'));
    checkpoint.signatures[2].keyId = witnesses[0].key['@id'];
    const content = { ...checkpoint };
    delete content['@id'];
    delete content.signatures;
    commitProof.checkpointId = checkpoint['@id'] = sha256(canonicalJSONBytes(content));
    const parsed = Checkpoint.parse(checkpoint);
    for (const [i, sig] of parsed.signatures.entries())
        checkpoint.signatures[i].value = signDemo([42, 44, 77][i], parsed.signingBytes(sig));
}

const vectors = [];
for (const profile of profiles) {
    const [oid, algorithm] = profile;
    const signer = meter(...profile);
    const session = input('history-session');
    session.publicKey = signer.key.key;
    session.ocmfBegin = signer.ocmf(session.ocmfBegin);
    session.ocmfEnd = signer.ocmf(session.ocmfEnd);
    makeVersion(session.poiEvidence.historicalEvidence.versions[0], signer.key);
    const file = algorithm + '.chargy';
    output(file, session);
    vectors.push({
        file,
        algorithm,
        oid: '1.3.6.1.5.5.7.6.' + oid,
        canonicalId: signer.key['@id'],
        sha256: sha256(JSON.stringify(session, null, 2) + '\n'),
    });
}
output('manifest.json', {
    evaluatedAt: '2026-11-01T00:16:21.000Z',
    measurementTimes: ['2026-06-01T10:00:00.000Z', '2026-06-01T10:30:00.000Z'],
    vectors,
});
console.log(write ? 'Generated five composite sessions.' : 'Five composite sessions reproduced byte for byte.');
