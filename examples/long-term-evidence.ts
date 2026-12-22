// Offline demonstration only. All trust inputs below are test fixtures.
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import {
    parseJSON,
    parseJSONObject,
    POIPublicKey,
    RoamingNetworkOperator,
    TrustAnchor,
    TrustContext,
    verifyCheckpointEvidenceChain,
    type EvidenceChainPolicy,
    type JSONObject,
    type EvidenceObservation,
} from '../src/index.ts';

interface Vector {
    id: string;
    trustAnchor: string;
    operator: string;
    checkpoints: string[];
    previousRecord: string;
    record: string;
    witnesses: { witness: string; key: string }[];
}

export function evidenceExample(): {
    authority: TrustContext;
    targets: { checkpoint: JSONObject; operator: JSONObject }[];
    chain: { record: JSONObject; operator: JSONObject }[];
    observations: EvidenceObservation[];
    policy: EvidenceChainPolicy;
} {
    const file = new URL('../tests/vectors/poi-lifecycle.json', import.meta.url);
    const vectors = JSON.parse(readFileSync(file, 'utf8')) as { evidenceRecords: Vector[] };
    const vector = vectors.evidenceRecords.find(v => v.id === 'lifecycle-evidence-renewal-sha384-to-sha512');
    if (!vector) throw new Error('Missing renewal fixture');
    const anchor = TrustAnchor.fromJSON(parseJSON(vector.trustAnchor));
    const operator = parseJSONObject(vector.operator);
    const rno = RoamingNetworkOperator.parse(operator, anchor.id);
    if (!rno.keyStatement) throw new Error('Missing operator key statement');
    const authority = TrustContext.create(anchor, rno.keyStatement, {
        trustedIdentityKeyIds: anchor.keys,
        otherIdentityKeys: rno.identityKeys,
        at: Date.parse('2026-10-20T12:20:00Z'),
    });
    const targets = vector.checkpoints.map(text => ({ checkpoint: parseJSONObject(text), operator }));
    const chain = [vector.previousRecord, vector.record].map(text => ({ record: parseJSONObject(text), operator }));
    // Simulated receipts. In production these come from a separately authenticated archive or timestamp service.
    const observations = [
        {
            observedAt: Date.parse('2026-10-20T12:13:00Z'),
            fullRecordSHA512:
                '74b549cbe4bdeb138e9ce5def5b49e72de9ac6c99899e91afb6bc441fcff6b7fe94d6ceaa71c5adf44ab343f7c6d3dd27311f8593ce0ea1b1c7aa8030d83820b',
        },
        {
            observedAt: Date.parse('2026-10-20T12:15:00Z'),
            fullRecordSHA512:
                'ee6c3ff58bae328f7eb5afc28eb386df5d8525207f83b506d94a1159733c208f97c1f9e0c67f57ae3cec11644e82db9001cb9bfdc7e26facd1e7e8e082863451',
        },
    ];
    const lifetime = {
        from: Date.parse('2026-01-01T00:00:00Z'),
        until: Date.parse('2027-01-01T00:00:00Z'),
        renewBefore: Date.parse('2028-01-01T00:00:00Z'),
    };
    const policy: EvidenceChainPolicy = {
        version: 'example-1',
        hashes: {
            sha256: lifetime,
            sha384: { ...lifetime, until: Date.parse('2026-10-20T12:14:00Z'), renewBefore: Date.parse('2026-10-20T12:16:00Z') },
            sha512: lifetime,
        },
        signatures: {
            Ed25519: { ...lifetime, minPublicKeyBytes: 32 },
            ES256: { ...lifetime, minPublicKeyBytes: 65 },
            'ML-DSA-65': { ...lifetime, minPublicKeyBytes: 1952 },
            'ML-DSA-87': { ...lifetime, minPublicKeyBytes: 2592 },
        },
        recordAlgorithms: ['ML-DSA-65', 'ML-DSA-87'],
        witnesses: vector.witnesses.map(w => ({ witness: w.witness, key: POIPublicKey.parse(parseJSON(w.key)) })),
    };
    return { authority, targets, chain, observations, policy };
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
    const { authority, targets, chain, observations, policy } = evidenceExample();
    console.log(JSON.stringify(verifyCheckpointEvidenceChain(authority, targets, chain, observations, policy), null, 2));
}
