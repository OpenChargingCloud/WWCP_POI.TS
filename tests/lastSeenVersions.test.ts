import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { asText, defined, readJSON } from './helpers.ts';

import { without } from '../src/json/value.ts';

import {
    ATTESTATION_CONTEXT,
    KeyUsages,
    LastSeenVersions,
    OutdatedAnswersError,
    POIClient,
    PRICE_STATEMENT_CONTEXT,
    PROOF_CONTEXT,
    PriceStatement,
    RoamingNetwork,
    SIGNING_KEY_CERTIFICATE_CONTEXT,
    TrustAnchor,
    auditPath,
    canonicalJSON,
    canonicalJSONBytes,
    clone,
    etagToJSON,
    leafHash,
    parseJSON,
    skeleton,
    toHex,
    toTimestamp,
    type CheckedChargingStation,
    type Fetch,
    type JSONObject,
} from '../src/index.ts';

// The cases of WWCP_POI3 (EVTalerOffersTests, b53b0b4): servers giving what is validly signed, and yet older than seen.

interface Key {
    readonly id: string;
    readonly cose: string;
    readonly sign: (json: JSONObject) => string;
}

/** An Ed25519 key of a fixed seed. */
function keyOf(seed: number): Key {
    const key = createPrivateKey({
        key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32, seed)]),
        format: 'der',
        type: 'pkcs8',
    });
    const spki = createPublicKey(key).export({ format: 'der', type: 'spki' });
    const cose = Buffer.concat([Buffer.from('a301012006215820', 'hex'), spki.subarray(spki.length - 32)]);

    return {
        id: createHash('sha256').update(cose).digest('hex'),
        cose: cose.toString('base64'),
        sign: json => sign(null, canonicalJSONBytes(json), key).toString('base64'),
    };
}

const HOLDERS = ['Alpha', 'Beta'].map((holder, index) => ({
    holder,
    identity: keyOf(1 + index),
    signing: keyOf(3 + index),
}));
const PRICES = keyOf(5);
const NEXT_PRICES = keyOf(6);

const NOW = Date.parse('2026-12-20T12:00:00.000Z');
const minutes = (count: number): number => NOW + count * 60_000;
const E1 = 'DE*GEF*E1*1';
const PRICES_PATH = '/priceStatements';

const keyJSON = (key: Key, holder: string): JSONObject => ({ '@id': key.id, key: key.cose, holder });

/** The roaming network QA with an operator of two holders, both of whom must sign. */
function networkOf(priceKeys: readonly Key[]): RoamingNetwork {
    const json = clone(readJSON('published/QA.json') as JSONObject);
    delete json['eTags'];

    const operator = defined((json['chargingStationOperators'] as JSONObject[])[0]);
    operator['signingKeys'] = priceKeys
        .map(key => ({ '@id': key.id, key: key.cose, usages: [KeyUsages.PriceStatements] }))
        .sort((left, right) => (left['@id'] < right['@id'] ? -1 : 1));

    const identityKeys = HOLDERS.map(({ identity, holder }) => keyJSON(identity, holder)).sort((left, right) =>
        asText(left['@id']) < asText(right['@id']) ? -1 : 1,
    );
    const statement: JSONObject = {
        '@context': 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/keyStatement/v3',
        roamingNetworkId: 'QA',
        roamingNetworkOperatorId: 'OCC',
        identityKeys,
        minConsensus: 2,
        signedAt: '2026-12-01T00:00:00.000Z',
        validUntil: '2026-12-31T00:00:00.000Z',
    };
    const signatures = HOLDERS.map(({ identity }) => {
        const by = { algorithm: 'Ed25519', keyId: identity.id };
        return { ...by, value: identity.sign({ ...statement, ...by }) };
    });

    json['operator'] = {
        '@id': 'OCC',
        name: { en: 'Open Charging Cloud' },
        keyStatement: without({ ...statement, signatures }, '@context'),
        signingKeyCertificates: [...HOLDERS]
            .sort((left, right) => (left.signing.id < right.signing.id ? -1 : 1))
            .map(({ holder, identity, signing }) => {
                const certificate: JSONObject = {
                    '@context': SIGNING_KEY_CERTIFICATE_CONTEXT,
                    roamingNetworkOperatorId: 'OCC',
                    signingKey: keyJSON(signing, holder),
                    signedAt: '2026-12-01T00:00:00.000Z',
                    algorithm: 'Ed25519',
                    keyId: identity.id,
                };
                return without({ ...certificate, value: identity.sign(certificate) }, '@context');
            }),
        identityKeys,
        minConsensus: 2,
        created: '2026-10-01T00:00:00.000Z',
        lastChange: '2026-10-20T00:00:00.000Z',
    };

    return RoamingNetwork.parse(json);
}

/** The child array pruned to its first entity, given as `entity`. */
const prunedToFirst = (
    children: readonly JSONObject[],
    kind: Parameters<typeof skeleton>[1],
    entity: JSONObject,
): JSONObject => ({
    '@size': children.length,
    '@leaves': [
        {
            '@index': 0,
            '@auditPath': auditPath(
                'sha256',
                children.map(child => leafHash('sha256', canonicalJSONBytes(skeleton(child, kind, 'sha256')))),
                0,
            ).map(toHex),
            '@entity': entity,
        },
    ],
});

const childrenOf = (json: JSONObject, property: string): JSONObject[] => json[property] as JSONObject[];

/** The proof of the station DE*GEF*S1 of a version, attested by both holders, each at its time. */
function proofOf(
    version: { digit: string; revision: number; attestedAt: readonly [number, number] },
    keys = [PRICES],
): JSONObject {
    const network = networkOf(keys);
    const root = skeleton(network.effectiveContent, 'roamingNetwork', 'sha256');
    const operators = childrenOf(network.effectiveContent, 'chargingStationOperators');
    const operator = defined(operators[0]);
    const pools = childrenOf(operator, 'chargingPools');
    const pool = defined(pools[0]);
    const stations = childrenOf(pool, 'chargingStations');

    root['chargingStationOperators'] = prunedToFirst(operators, 'chargingStationOperator', {
        ...skeleton(operator, 'chargingStationOperator', 'sha256'),
        chargingTariffs: defined(operator['chargingTariffs']),
        chargingPools: prunedToFirst(pools, 'chargingPool', {
            ...skeleton(pool, 'chargingPool', 'sha256'),
            chargingStations: prunedToFirst(stations, 'chargingStation', defined(stations[0])),
        }),
    });

    const commitId = version.digit.repeat(64);

    return {
        '@context': PROOF_CONTEXT,
        hashAlgorithm: 'sha256',
        commitId,
        revision: version.revision,
        roamingNetwork: root,
        attestations: HOLDERS.map(({ signing }, index) => {
            const attestation: JSONObject = {
                '@context': ATTESTATION_CONTEXT,
                roamingNetworkId: 'QA',
                commitId,
                revision: version.revision,
                eTag: etagToJSON(network.effectiveTreeETag('sha256')),
                role: 'roamingNetworkOperator',
                signer: 'OCC',
                signedAt: toTimestamp(defined(version.attestedAt[index])),
                validUntil: toTimestamp(minutes(120)),
                algorithm: 'Ed25519',
                keyId: signing.id,
            };
            return { ...attestation, value: signing.sign(attestation) };
        }),
    };
}

/** A price statement of DE*GEF: its DC tariff at the given price per kWh. */
function stated(
    price: number,
    sequence: number,
    previous: PriceStatement | undefined,
    signedAt: number,
    more: { validFrom?: number; validUntil?: number; entityType?: string; entityId?: string } = {},
): PriceStatement {
    const statement: JSONObject = {
        '@context': PRICE_STATEMENT_CONTEXT,
        roamingNetworkId: 'QA',
        entityType: more.entityType ?? 'EVSE',
        entityId: more.entityId ?? E1,
        priceStatus: {
            prices: [
                {
                    chargingTariffId: 'DE*GEF*T_DC',
                    elements: [{ priceComponents: [{ type: 'ENERGY', price: parseJSON(String(price)), stepSize: 1 }] }],
                },
            ],
        },
        validFrom: toTimestamp(more.validFrom ?? signedAt),
        ...(more.validUntil === undefined ? {} : { validUntil: toTimestamp(more.validUntil) }),
        sequence,
        ...(previous === undefined ? {} : { previous: previous.digestHex() }),
        role: 'chargingStationOperator',
        signer: 'DE*GEF',
        signedAt: toTimestamp(signedAt),
        algorithm: 'Ed25519',
        keyId: PRICES.id,
    };
    return PriceStatement.parse({ ...statement, value: PRICES.sign(statement) });
}

/** What each server gives, by the host of its URL. */
type Views = Record<
    string,
    { readonly proof: JSONObject; readonly prices?: readonly PriceStatement[]; readonly wait?: Promise<void> }
>;

const PROOF = proofOf({ digit: 'a', revision: 1, attestedAt: [minutes(-20), minutes(-20)] });

const anchorOf = (...hosts: string[]): TrustAnchor =>
    TrustAnchor.create(
        'QA',
        hosts.map(host => `https://${host}/RNs/QA`),
        HOLDERS.map(({ identity }) => [identity.id]),
        2,
    );

const answering =
    (views: Views): Fetch =>
    async url => {
        const view = defined(views[new URL(url).host], url);
        await view.wait;
        const body = url.endsWith(PRICES_PATH) ? { priceStatements: (view.prices ?? []).map(({ json }) => json) } : view.proof;
        return { ok: true, status: 200, text: async () => Promise.resolve(canonicalJSON(body)) };
    };

const ask = async (
    views: Views,
    lastSeen: LastSeenVersions | undefined,
    hosts: readonly string[],
    options: { at?: number; station?: boolean } = {},
): Promise<CheckedChargingStation> =>
    new POIClient(anchorOf(...hosts), { fetch: answering(views) }).chargingStation(
        options.station === true ? { chargingStationId: 'DE*GEF*S1' } : { evseId: E1 },
        { at: options.at ?? NOW, ...(lastSeen === undefined ? {} : { lastSeen }) },
    );

/** Why no server is taken; undefined where one is. */
async function refusal(answer: Promise<CheckedChargingStation>): Promise<string | undefined> {
    try {
        await answer;
        return undefined;
    } catch (e) {
        if (e instanceof OutdatedAnswersError) return defined(e.outdatedAnswers[0]).description;
        throw e;
    }
}

describe('The latest versions seen', () => {
    const old = stated(0.65, 0, undefined, minutes(-10));
    const current = stated(0.79, 1, old, minutes(-5));

    it('pass over a server giving an older price than seen, or none, and name it', async () => {
        const views: Views = {
            new: { proof: PROOF, prices: [current] },
            old: { proof: PROOF, prices: [old] },
            none: { proof: PROOF },
        };
        const lastSeen = new LastSeenVersions();

        expect((await ask(views, lastSeen, ['new'])).outdatedAnswers).toEqual([]);
        expect((await ask(views, lastSeen, ['new'])).outdatedAnswers).toEqual([]);

        const passedOver = await ask(views, lastSeen, ['old', 'none', 'new']);
        expect(passedOver.source).toBe('https://new/RNs/QA');
        expect(defined(passedOver.prices.get('EVSE:' + E1)).digest).toBe(current.digestHex());

        const older = `The price statement 0 of the EVSE '${E1}' is an older one: its price statement 1 was seen!`;
        const missing = `The price statement of the EVSE '${E1}' is missing, although its price statement 1 was seen and is still valid!`;
        expect(passedOver.outdatedAnswers).toEqual([
            { source: 'https://old/RNs/QA', description: older },
            { source: 'https://none/RNs/QA', description: missing },
        ]);

        await expect(ask(views, lastSeen, ['old', 'none'])).rejects.toMatchObject({
            name: 'OutdatedAnswersError',
            reasonCode: 'INVALID_DATA',
            message: `No server of the roaming network 'QA' gave a proof and price statements that verify: https://old/RNs/QA: ${older}; https://none/RNs/QA: ${missing}`,
            outdatedAnswers: passedOver.outdatedAnswers,
        });

        // One that does not remember takes it, and what was never seen is not missed.
        const unremembered = await ask(views, undefined, ['old', 'new']);
        expect(unremembered.source).toBe('https://old/RNs/QA');
        expect(unremembered).not.toHaveProperty('outdatedAnswers');
        expect((await ask(views, new LastSeenVersions(), ['old', 'new'])).source).toBe('https://old/RNs/QA');
    });

    it('are not contradicted, and only what is signed is remembered', async () => {
        const lastSeen = new LastSeenVersions();
        const refused = async (statement: PriceStatement | undefined, at = NOW): Promise<string | undefined> =>
            refusal(
                ask({ poi: { proof: PROOF, prices: statement === undefined ? [] : [statement] } }, lastSeen, ['poi'], { at }),
            );

        expect(await refused(current)).toBeUndefined();
        await expect(refused(PriceStatement.parse({ ...current.json, sequence: 900_000 }))).rejects.toThrow(
            /The signature of the price statement is invalid/u,
        );
        expect(await refused(stated(0.1, 1, old, minutes(-5)))).toBe(
            `The price statement 1 of the EVSE '${E1}' is another one than the one seen: a split view!`,
        );
        expect(await refused(stated(0.1, 2, old, minutes(-4)))).toBe(
            `The price statement 2 of the EVSE '${E1}' does not follow the one seen before!`,
        );
        expect(await refused(stated(0.1, 1_000_002, current, minutes(-4)))).toBe(
            `The price statement 1000002 of the EVSE '${E1}' lies more than 1000000 beyond the one seen before, 1!`,
        );
        expect(await refused(current)).toBeUndefined();

        // Statement 2 begins in five minutes and ends in ten.
        const two = stated(0.99, 2, current, NOW, { validFrom: minutes(5), validUntil: minutes(10) });
        const older = `The price statement 1 of the EVSE '${E1}' is an older one: its price statement 2 was seen!`;

        expect(await refused(two)).toBeUndefined();
        expect(await refused(current), 'Not in force yet, it replaces nothing.').toBeUndefined();
        expect(await refused(current, minutes(5) - 1)).toBeUndefined();
        expect(await refused(current, minutes(5))).toBe(older);
        expect(await refused(undefined, minutes(6))).toMatch(/is missing, although its price statement 2 was seen/u);
        expect(await refused(undefined, minutes(10))).toMatch(/is missing/u);
        expect(await refused(current, minutes(11)), 'Over, it still replaced the one before.').toBe(older);
        expect(await refused(undefined, minutes(11)), 'Over, it is not missed.').toBeUndefined();
    });

    it('take a next price statement exactly as far beyond the one seen as a server takes it', async () => {
        const lastSeen = new LastSeenVersions();
        const far = stated(0.8, 1_000_001, current, minutes(-4));

        await ask({ poi: { proof: PROOF, prices: [current] } }, lastSeen, ['poi']);
        expect(await refusal(ask({ poi: { proof: PROOF, prices: [far] } }, lastSeen, ['poi']))).toBeUndefined();
        expect(await refusal(ask({ poi: { proof: PROOF, prices: [current] } }, lastSeen, ['poi']))).toMatch(/is an older one/u);
    });

    it('miss the prices of the pool and the station of any query, and of an EVSE where it or its station is asked for', async () => {
        const e2 = stated(0.5, 0, undefined, minutes(-10), { entityId: 'DE*GEF*E1*2' });
        const pool = stated(0.6, 0, undefined, minutes(-10), { entityType: 'ChargingPool', entityId: 'DE*GEF*P1' });
        const lastSeen = new LastSeenVersions();
        const give = async (prices: readonly PriceStatement[], station: boolean): Promise<string | undefined> =>
            refusal(ask({ poi: { proof: PROOF, prices } }, lastSeen, ['poi'], { station }));

        expect(await give([current, e2, pool], true)).toBeUndefined();
        expect(await give([current, pool], false), 'The other EVSE is not asked for.').toBeUndefined();
        expect(await give([current, pool], true)).toBe(
            "The price statement of the EVSE 'DE*GEF*E1*2' is missing, although its price statement 0 was seen and is still valid!",
        );
        expect(await give([current], false)).toMatch(/^The price statement of the ChargingPool 'DE\*GEF\*P1' is missing/u);
    });

    it('do not miss a price statement whose signing key the operator has no more', async () => {
        const lastSeen = new LastSeenVersions();
        const renewed = proofOf({ digit: 'b', revision: 2, attestedAt: [minutes(-1), minutes(-1)] }, [NEXT_PRICES]);

        await ask({ poi: { proof: PROOF, prices: [current] } }, lastSeen, ['poi']);
        expect(await refusal(ask({ poi: { proof: PROOF } }, lastSeen, ['poi']))).toMatch(/is missing/u);
        expect(await refusal(ask({ poi: { proof: renewed } }, lastSeen, ['poi']))).toBeUndefined();
    });

    it('pass over an older version, unless both holders attested it later', async () => {
        const lastSeen = new LastSeenVersions();
        const give = async (proof: JSONObject): Promise<string | undefined> =>
            refusal(ask({ poi: { proof } }, lastSeen, ['poi']));
        const before = (attestedAt: readonly [number, number]): JSONObject => proofOf({ digit: 'a', revision: 1, attestedAt });
        const after = proofOf({ digit: 'b', revision: 2, attestedAt: [minutes(-5), minutes(-5)] });
        const older = (attestedAt: number): string =>
            `The version of the roaming network 'QA' is an older one: revision 1, attested at ${toTimestamp(attestedAt)}, after revision 2, attested at ${toTimestamp(minutes(-5))}, was seen!`;

        expect(await give(after)).toBeUndefined();
        expect(await give(PROOF)).toBe(older(minutes(-20)));
        expect(await give(before([minutes(-1), minutes(-20)])), 'One key alone renews nothing.').toBe(older(minutes(-20)));
        expect(await give(before([minutes(-5), minutes(-5)]))).toBe(older(minutes(-5)));
        expect(
            await give(before([minutes(-5) + 1, minutes(-1)])),
            'What its operator says to be its version now.',
        ).toBeUndefined();

        // The higher revision, attested earlier, is none of an older version, and does not take the time back.
        expect(await give(after)).toBeUndefined();
        expect(await give(before([minutes(-5) + 1, minutes(-5) + 1]))).toMatch(/is an older one/u);
    });

    it('do not blame a server asked before the new price was seen, nor does it take that price back', async () => {
        let answer = (): void => undefined;
        const wait = new Promise<void>(resolve => (answer = resolve));
        const lastSeen = new LastSeenVersions();
        const slow = ask({ slow: { proof: PROOF, prices: [old], wait } }, lastSeen, ['slow']);

        await ask({ fast: { proof: PROOF, prices: [current] } }, lastSeen, ['fast']);
        answer();

        expect((await slow).outdatedAnswers).toEqual([]);
        expect(await refusal(ask({ slow: { proof: PROOF, prices: [old] } }, lastSeen, ['slow']))).toMatch(/is an older one/u);
    });

    it('find a split view with what another call saw meanwhile', async () => {
        let answer = (): void => undefined;
        const wait = new Promise<void>(resolve => (answer = resolve));
        const lastSeen = new LastSeenVersions();
        const slow = refusal(
            ask({ slow: { proof: PROOF, prices: [stated(0.1, 1, old, minutes(-5))], wait } }, lastSeen, ['slow']),
        );

        await ask({ fast: { proof: PROOF, prices: [current] } }, lastSeen, ['fast']);
        answer();

        expect(await slow).toMatch(/is another one than the one seen: a split view!$/u);
    });

    it('survive a restart as text, and can be forgotten', async () => {
        const views: Views = { new: { proof: PROOF, prices: [current] }, old: { proof: PROOF, prices: [old] } };
        const lastSeen = new LastSeenVersions();
        await ask(views, lastSeen, ['new']);

        const text = lastSeen.toText();
        const restarted = LastSeenVersions.parse(text);

        expect(await refusal(ask(views, restarted, ['old']))).toMatch(/is an older one/u);
        expect((await ask(views, restarted, ['new'])).outdatedAnswers).toEqual([]);
        expect(restarted.toText()).toBe(text);
        expect(restarted.forget('qa')).toBe(true);
        expect(restarted.forget('QA')).toBe(false);
        expect((await ask(views, restarted, ['old'])).source).toBe('https://old/RNs/QA');
        expect(lastSeen.toText(), 'Another one is not changed by it.').toBe(text);
    });

    it('are read only as they were written', async () => {
        const lastSeen = new LastSeenVersions();
        await ask({ poi: { proof: PROOF, prices: [current] } }, lastSeen, ['poi']);

        const text = lastSeen.toText();
        const network = defined((parseJSON(text) as { roamingNetworks: JSONObject[] }).roamingNetworks[0]);
        const reading =
            (...networks: JSONObject[]): (() => unknown) =>
            () =>
                LastSeenVersions.parse(canonicalJSON({ roamingNetworks: networks }));
        const invalid = 'The latest versions seen name an invalid roaming network!';

        expect(() => LastSeenVersions.parse('{')).toThrow(/^The latest versions seen are no JSON: /u);
        for (const none of ['{}', '[]', '{"roamingNetworks":{}}'])
            expect(() => LastSeenVersions.parse(none)).toThrow(
                "The latest versions seen are a JSON object with an array 'roamingNetworks'!",
            );
        const changes: JSONObject[] = [
            { roamingNetworkId: ' ' },
            { commitId: 'A'.repeat(64) },
            { commitId: 'a'.repeat(63) },
            { revision: -1 },
            { attestedAt: 'yesterday' },
            { priceStatements: {} },
        ];
        for (const change of changes) expect(reading({ ...network, ...change })).toThrow(invalid);
        expect(() => LastSeenVersions.parse('{"roamingNetworks":[1]}')).toThrow(invalid);

        expect(reading({ ...network, priceStatements: [{ ...current.json, sequence: '1' }] })).toThrow(
            "The latest versions seen of the roaming network 'QA' have an invalid price statement: Missing or invalid sequence!",
        );
        expect(reading({ ...network, priceStatements: [1] })).toThrow(
            "The latest versions seen of the roaming network 'QA' have an invalid price statement: no JSON object",
        );
        const other = `The price statement 1 of the EVSE '${E1}' is of another roaming network than`;
        expect(reading({ ...network, roamingNetworkId: 'QB' })).toThrow(`${other} 'QB', or a second one of its entity!`);
        expect(reading({ ...network, priceStatements: [current.json, current.json] })).toThrow(
            `${other} 'QA', or a second one of its entity!`,
        );
        expect(reading(network, { ...network, roamingNetworkId: 'qa' })).toThrow(
            /^The latest versions seen name the roaming network '(?:QA|qa)' twice!$/u,
        );
        expect(reading(network)).not.toThrow();
    });
});
