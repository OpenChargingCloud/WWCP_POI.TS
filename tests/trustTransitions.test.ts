import { readFileSync } from 'node:fs';
import { describe, expect, test } from 'vitest';
import {
    TrustAnchor,
    TrustContext,
    KeyStatement,
    TrustTransition,
    VerifiedTrustTransition,
    initialTrustEpoch,
    EpochProfiles,
    verifyChargingStation,
    parseJSON,
    applyVerifiedTrustTransition,
    emptyObservedVersions,
    compareObservedVersions,
    checkpointVersionObservation,
    checkpointRootVersionObservation,
    Checkpoint,
    verifyChargingDocumentKeys,
    trustPolicyId,
    TrustListCuratorAnchor,
} from '../src/index.ts';
import type { JSONObject, JSONValue } from '../src/index.ts';
import { POIError } from '../src/errors.ts';
import { urlForHashing } from '../src/verifier/trustTransitions.ts';
const data = parseJSON(readFileSync(new URL('./vectors/trust-transitions.json', import.meta.url), 'utf8')) as JSONObject;
const required = (name: string): JSONObject => data[name] as JSONObject,
    anchor = TrustAnchor.parse(data['anchor'] as string),
    operator = required('operator'),
    now = Date.parse(data['now'] as string);
const context = (): TrustContext =>
    TrustContext.create(anchor, KeyStatement.parse(operator['keyStatement']), { trustedIdentityKeyIds: anchor.keys, at: now });
function verified(name: string = 'policy'): VerifiedTrustTransition {
    return VerifiedTrustTransition.verify(context(), operator, TrustTransition.parse(data[name] ?? null), {
        acceptedAt: now,
        epoch: initialTrustEpoch(),
        sequence: 0,
    });
}
describe('Experimental compact trust succession', () => {
    test('both independently counted holder quorums authorize the exact target policy and identity keys', () => {
        const result = verified();
        expect(result.context.requiredConsensus).toBe(2);
        expect(result.signedBy.old).toHaveLength(2);
        expect(result.signedBy.next).toHaveLength(2);
        expect(result.context.anchor.urls[0]).toContain('next.poi.example');
        expect(result.context.anchor.keys.some(id => anchor.keys.includes(id))).toBe(false);
    });
    test('a new-only or old-only signature set cannot establish succession', () => {
        for (const side of ['old', 'new']) {
            const original = required('policy'),
                changed = {
                    ...original,
                    signatures: (original['signatures'] as JSONObject[]).filter(signature => signature['side'] === side),
                };
            expect(() =>
                VerifiedTrustTransition.verify(context(), operator, TrustTransition.parse(changed), {
                    acceptedAt: now,
                    epoch: initialTrustEpoch(),
                    sequence: 0,
                }),
            ).toThrow(/quorum/);
        }
    });
    test('changing target URLs, sequence, parent, statement or interval does not preserve authorization', () => {
        for (const change of [
            { toAnchor: anchor.toQRCode() },
            { fromStatementDigest: '00'.repeat(32) },
            { signedAt: '2031-01-01T00:00:00.000Z' },
        ] as JSONObject[])
            expect(() =>
                VerifiedTrustTransition.verify(context(), operator, TrustTransition.parse({ ...required('policy'), ...change }), {
                    acceptedAt: now,
                    epoch: initialTrustEpoch(),
                    sequence: 0,
                }),
            ).toThrow();
        expect(() =>
            VerifiedTrustTransition.verify(context(), operator, TrustTransition.parse(data['policy'] ?? null), {
                acceptedAt: now,
                epoch: initialTrustEpoch(),
                sequence: 1,
            }),
        ).toThrow();
    });
    test('policy succession preserves old points and is idempotent when reverified', () => {
        const cp = Checkpoint.parse(data['head']),
            state = compareObservedVersions(
                emptyObservedVersions(),
                [checkpointVersionObservation(cp), checkpointRootVersionObservation(cp)],
                'current',
                now,
            ).state;
        const changed = applyVerifiedTrustTransition(state, verified(), now);
        expect(changed.accepted).toBe(true);
        expect(changed.state.points.some(point => point.digest === cp.id)).toBe(true);
        expect(changed.state.transitions).toHaveLength(1);
        expect(applyVerifiedTrustTransition(changed.state, verified(), now).state.transitions).toHaveLength(1);
    });
    test('a final checkpoint may close the same root; the exact deterministic genesis opens the next epoch without clearing old points', () => {
        const cp = Checkpoint.parse(data['head']),
            before = compareObservedVersions(
                emptyObservedVersions(),
                [checkpointVersionObservation(cp), checkpointRootVersionObservation(cp)],
                'current',
                now,
            ).state;
        const result = applyVerifiedTrustTransition(before, verified('epoch'), now);
        expect(result.accepted).toBe(true);
        expect(result.state.heads[JSON.stringify(['checkpoint', 'network'])]?.epoch).toBe('2');
        expect(result.state.heads[JSON.stringify(['station', 'network'])]?.epoch).toBe('2');
        expect(result.state.points.some(point => point.digest === cp.id)).toBe(true);
        expect(result.state.points.some(point => point.kind === 'checkpoint' && point.final === true)).toBe(true);
        expect(compareObservedVersions(result.state, [checkpointVersionObservation(cp)], 'current', now).accepted).toBe(false);
    });
    test('an epoch jump does not erase a previously authenticated fork', () => {
        const cp = Checkpoint.parse(data['head']),
            point = checkpointVersionObservation(cp),
            before = compareObservedVersions(emptyObservedVersions(), [point], 'current', now).state;
        const fork = compareObservedVersions(before, [{ ...point, digest: 'ab'.repeat(32) }], 'historical', now).state;
        expect(applyVerifiedTrustTransition(fork, verified('epoch'), now).accepted).toBe(false);
    });
});
describe('POI-authorized CPO document keys', () => {
    test('maps real COSE keys without imposing the meter pilot on CPO signatures', () => {
        const keys = verifyChargingDocumentKeys(context(), data['baseProof'] ?? null, {
            evseId: 'DE*POI*E1*1',
            operatorId: 'DE*POI',
            at: Date.parse('2026-11-01T00:05:01.000Z'),
        });
        expect(keys.keys[0]?.algorithm).toBe('EdDSA-Ed25519');
        expect(keys.keys[0]?.encodings).toEqual(['COSE_Key', 'CBOR', 'base64']);
        expect(() =>
            verifyChargingDocumentKeys(context(), data['baseProof'] ?? null, {
                evseId: 'DE*POI*E1*1',
                operatorId: 'FOREIGN',
                at: now,
            }),
        ).toThrow();
    });
});

test('verified epoch profiles constrain current station identifications, signature algorithms and epoch start', () => {
    const result = verified('epoch');
    expect(verifyChargingStation(result.context, data['epochProof'] ?? null, { evseId: 'DE*POI*E1*1' }).attestedBy).toHaveLength(
        2,
    );
    expect(() => verifyChargingStation(result.context, data['baseProof'] ?? null, { evseId: 'DE*POI*E1*1' })).toThrow();
    const epoch = {
        ...result.epoch,
        profiles: EpochProfiles.parse({ ...result.epoch.profiles.toJSON(), signatureAlgorithms: ['ML-DSA-65'] }),
    };
    expect(() =>
        verifyChargingStation(TrustContext.withEpoch(result.context, epoch), data['epochProof'] ?? null, {
            evseId: 'DE*POI*E1*1',
        }),
    ).toThrow();
});

test('even a dual-quorum wrapper does not authorize a malformed target operational certificate', () => {
    expect(() => verified('invalidCertificate')).toThrow();
});

// D112 of WWCPPOIConformanceTests: what is signed and shown is what the roaming network holds afterwards.
describe('The operators of a transition are written as the content holds them', () => {
    const order = 'its elements are in the order the content holds them in';
    const alterations: readonly (readonly [string, (given: JSONObject) => JSONObject, string])[] = [
        ['identityKeys', (given): JSONObject => ({ identityKeys: reversed(given['identityKeys']) }), order],
        [
            'signingKeyCertificates',
            (given): JSONObject => ({ signingKeyCertificates: reversed(given['signingKeyCertificates']) }),
            order,
        ],
        ['colour', (): JSONObject => ({ colour: 'blue' }), 'the content leaves it out'],
        [
            '@context',
            (): JSONObject => ({ '@context': 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/operator/v1' }),
            'embedded, an object names no JSON-LD context',
        ],
    ];
    // A context is named by the object it is in.
    const path = (side: string, property: string): string => (property === '@context' ? side : `${side}.${property}`);
    const reversed = (list: JSONValue | undefined): JSONValue[] => [...(list as JSONValue[])].reverse();
    const verify = (from: JSONObject, to: JSONObject): VerifiedTrustTransition =>
        VerifiedTrustTransition.verify(context(), from, TrustTransition.parse({ ...required('policy'), toOperator: to }), {
            acceptedAt: now,
            epoch: initialTrustEpoch(),
            sequence: 0,
        });
    const target = required('policy')['toOperator'] as JSONObject;

    test('both as they are held are taken', () => {
        expect(verify(operator, target).signedBy.old).toHaveLength(2);
        expect(target).toEqual(required('targetOperator'));
    });

    test('a target operator with its certificates out of order is refused', () => {
        const given = { ...target, signingKeyCertificates: reversed(target['signingKeyCertificates']) };
        // Refused for it alone, whether its quorums signed it or not.
        expect(() => verify(operator, given)).toThrow(
            "'toOperator.signingKeyCertificates' is not written as the content holds it",
        );
    });

    test.each(alterations)('the previous operator is refused for its %s', (property, alter, reason) => {
        expect(() => verify({ ...operator, ...alter(operator) }, target)).toThrow(
            new POIError(`'${path('fromOperator', property)}' is not written as the content holds it: ${reason}!`),
        );
    });

    test.each(alterations)('the target operator is refused for its %s', (property, alter, reason) => {
        expect(() => verify(operator, { ...target, ...alter(target) })).toThrow(
            new POIError(`'${path('toOperator', property)}' is not written as the content holds it: ${reason}!`),
        );
    });
});

// The fingerprints and policy ids WWCP_POI3 5fdeb29 calculates.
test('hashes URLs as the WHATWG URL standard serializes them, what is percent-encoded as it is written', () => {
    const fingerprint = (...urls: string[]): string =>
        TrustListCuratorAnchor.create(
            'EU-METROLOGY',
            ['499e373805fa3ff25a2f45aa0ad1161b19d3a29e73fd013c9ddb2923201e69f4'],
            1,
            urls,
        ).fingerprint;
    for (const [expected, ...urls] of [
        ['b167dd9b5d0e0996ba4e641484e98d7d13a3a6132d795b63f818929a132462be', 'HTTPS://METROLOGY.example.eu:443/Poi//'],
        ['00f64c9a356068158b1d100aa1232f17683216014dc7d343f241b6d82874ac02', 'https://metrology.example.eu/a/../b/%2e%2e/./poi'],
        ['d4a9189f9ef71d7b0e39706d05c5c8326aa59da27f4a39148a82af2249b39d62', 'https://metrology.example.eu/pr\u00fcfung'],
        ['70588eb9ffd27558820ed982065f5569c14a9490bce3cef83758cda38c8d1ea8', 'https://metrology.example.eu/pr%c3%bcfung'],
        ['ea2fdb1770452879204a0f9726c91b8b1e941a243560ef0bbf15985914d59a2b', 'https://metrology.example.eu/poi|eu'],
        ['c4efc699cd19e382e1e9ad70f59996d813559b77e29f1bbee8c747eda2b6c29b', 'https://b\u00fccher.example.eu/poi'],
        [
            '4e477702db87302cdddf96f959659ac6d871b27c6ba7a6ed1b0de5d8308dec9f',
            'https://metrology.example.eu/~poi',
            'https://metrology.example.eu/%7Epoi',
        ],
    ] as const)
        expect(fingerprint(...urls)).toBe(expected);
    // One URL, spelled twice.
    expect(() => fingerprint('https://b\u00fccher.example.eu/poi', 'https://xn--bcher-kva.example.eu/poi')).toThrow(
        'Invalid curator URLs!',
    );
});

test('hashes a URL that is none, or has a backslash, as it is written', () => {
    const policyId = (url: string): string => trustPolicyId(TrustAnchor.create('QA', [url], ['a'.repeat(64)]));
    expect(policyId('https://A.org:443/x/RNs/QA/')).toBe(policyId('https://a.org/x/RNs/QA'));
    expect(urlForHashing('https://a.org/x\\y/RNs/QA')).toBe('https://a.org/x\\y/RNs/QA');
    // A trust anchor does not take one with a backslash any more (8.6).
    expect(() => policyId('https://a.org/x\\y/RNs/QA')).toThrow(
        'must not contain white space, control characters or a backslash!',
    );
    // Nor one whose host is a number and no IPv4 address, which `URL` does not take.
    expect(urlForHashing('https://1.2.3.4.5/RNs/QA/')).toBe('https://1.2.3.4.5/RNs/QA');
    expect(() => policyId('https://1.2.3.4.5/RNs/QA')).toThrow('must name a valid host and, if any, a port from 1 to 65535!');
});
