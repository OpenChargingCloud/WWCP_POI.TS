import { describe, expect, it } from 'vitest';

import { AT, defined, readText } from './helpers.ts';
import { anchorPQ } from './qa.ts';

import { POIClient, type Fetch } from '../src/client.ts';
import { TrustAnchor } from '../src/proofs/trustAnchor.ts';
import { parseJSONBytes } from '../src/json/parse.ts';

// An app selects the EVSE DE*GEF*E1*1 and downloads its station proof and price statements from the servers the trust
// anchor names: the first is down, the second answers with a station of another power, the third as it should.

describe('POIClient', () => {
    const scanned = anchorPQ;
    const anchor = TrustAnchor.create(
        'QA',
        ['https://down.example/RNs/QA', 'https://forged.example/RNs/QA', 'https://open.charging.cloud/RNs/QA'],
        scanned.keys,
        scanned.minConsensus,
        scanned.name,
        scanned.description,
    );

    const requested: string[] = [];

    const fetch: Fetch = async url => {
        requested.push(url);

        if (url.startsWith('https://down.example/')) throw new Error('connection refused');

        const proof = readText('proofs/QA-proof-station-DE_GEF_S1.json');
        const statements = readText('published/QA-epoch-2-checkpoint-0-priceStatements.json');

        const body = url.endsWith('/proof')
            ? url.startsWith('https://forged.example/')
                ? proof.replace('"maxPower": 300000', '"maxPower": 400000')
                : proof
            : statements;

        return Promise.resolve({ ok: true, status: 200, text: async () => Promise.resolve(body) });
    };

    it('checks the station and its prices, from the first server whose answer verifies', async () => {
        const client = new POIClient(anchor, { fetch });
        const checked = await client.chargingStation({ evseId: 'DE*GEF*E1*1' }, { at: AT });

        expect(checked.source).toBe('https://open.charging.cloud/RNs/QA');
        expect(checked.originalBytes).toBeUndefined();
        expect(checked.station.chargingStation['@id']).toBe('DE*GEF*S1');
        expect(defined(checked.prices.get('EVSE:DE*GEF*E1*1')).statement.sequence).toBe(3);
        expect(requested).toContain('https://open.charging.cloud/RNs/QA/EVSEs/DE*GEF*E1*1/proof');
        expect(requested).toContain('https://open.charging.cloud/RNs/QA/EVSEs/DE*GEF*E1*1/priceStatements');
    });

    it('preserves the successful response bytes for replay, including whitespace, with both binary adapters', async () => {
        const proof = new TextEncoder().encode(' \n' + readText('proofs/QA-proof-station-DE_GEF_S1.json') + '\n');
        const prices = new TextEncoder().encode(readText('published/QA-epoch-2-checkpoint-0-priceStatements.json') + '  ');
        const binary: Fetch = async url =>
            Promise.resolve(
                url.endsWith('/proof')
                    ? new Response(proof)
                    : {
                          ok: true,
                          status: 200,
                          text: async () => Promise.reject(new Error('Unexpected text fallback')),
                          arrayBuffer: async () => Promise.resolve(prices.buffer),
                      },
            );
        const client = new POIClient(anchor, { fetch: binary, retainOriginalBytes: true });
        const result = await client.chargingStation({ evseId: 'DE*GEF*E1*1' }, { at: AT });
        const bytes = defined(result.originalBytes);
        expect(bytes.chargingStationProof).toEqual(proof);
        expect(bytes.priceStatements).toEqual(prices);
        prices.fill(0);
        expect(parseJSONBytes(bytes.chargingStationProof)).toEqual(result.documents.chargingStationProof);
        expect(parseJSONBytes(bytes.priceStatements)).toEqual(result.documents.priceStatements);
        await expect(
            new POIClient(anchor, { fetch, retainOriginalBytes: true }).offers('DE*GEF*E1*1', { at: AT }),
        ).rejects.toThrow('Original bytes unavailable');
    });

    it('refuses malformed UTF-8 and BOMs identically on HTTP streams, array buffers and offline replay', async () => {
        const only = TrustAnchor.create('QA', ['https://down.example/RNs/QA'], scanned.keys, scanned.minConsensus);
        for (const bytes of [Uint8Array.of(34, 128, 34), Uint8Array.of(239, 187, 191, 123, 125)]) {
            let reason = '';
            try {
                parseJSONBytes(bytes);
            } catch (error) {
                if (error instanceof Error) reason = error.message;
            }
            expect(reason.length).toBeGreaterThan(0);
            for (const stream of [true, false]) {
                const binary: Fetch = async () =>
                    Promise.resolve(
                        stream
                            ? new Response(bytes)
                            : {
                                  ok: true,
                                  status: 200,
                                  text: async () => Promise.resolve('{}'),
                                  arrayBuffer: async () => Promise.resolve(bytes.buffer),
                              },
                    );
                await expect(new POIClient(only, { fetch: binary }).offers('DE*GEF*E1*1', { at: AT })).rejects.toThrow(reason);
            }
        }
    });

    it('refuses when no server gives what verifies', async () => {
        const forgedOnly = TrustAnchor.create('QA', ['https://forged.example/RNs/QA'], scanned.keys, scanned.minConsensus);
        await expect(new POIClient(forgedOnly, { fetch }).chargingStation({ evseId: 'DE*GEF*E1*1' }, { at: AT })).rejects.toThrow(
            /gave a proof and price statements that verify/,
        );
    });

    it('checks an offer proof of an EVSE, passing over servers that are down or omit complete offers', async () => {
        // QA-proof-station-DE_GEF_S1 has no chargingTariffOffers at all (absent = complete empty); forged.example tampers maxPower.
        const offerFetch: Fetch = async url => {
            if (url.startsWith('https://down.example/')) throw new Error('connection refused');
            const proof = readText('proofs/QA-proof-station-DE_GEF_S1.json');
            const body = url.startsWith('https://forged.example/')
                ? proof.replace('"maxPower": 300000', '"maxPower": 400000')
                : proof;
            return Promise.resolve({ ok: true, status: 200, text: async () => Promise.resolve(body) });
        };

        const checked = await new POIClient(anchor, { fetch: offerFetch }).offers('DE*GEF*E1*1', { at: AT });

        expect(checked.source).toBe('https://open.charging.cloud/RNs/QA');
        expect(checked.offers.evseId).toBe('DE*GEF*E1*1');
        expect(checked.offers.operatorCoveringOffers).toEqual([]);
        expect(checked.offers.regularTariffs.length).toBeGreaterThan(0);
    });

    // The first server answers in a way the client does not wait for or read; the others as before.
    const answering =
        (first: (url: string, signal?: AbortSignal) => ReturnType<Fetch>): Fetch =>
        async (url, init) =>
            url.startsWith('https://down.example/') ? first(url, init?.signal) : fetch(url, init);

    it('passes over a server that does not answer within the timeout', async () => {
        const hanging = answering(async () => new Promise(() => undefined));
        const checked = await new POIClient(anchor, { fetch: hanging, timeout: 50 }).chargingStation(
            { evseId: 'DE*GEF*E1*1' },
            { at: AT },
        );

        expect(checked.source).toBe('https://open.charging.cloud/RNs/QA');
    });

    it('reads no answer larger than its limit, by its Content-Length, its body or its text', async () => {
        const limit = 1024 * 1024;
        const large = '['.padEnd(limit + 1, ' ') + ']';
        const byHeader: Fetch = answering(async () =>
            Promise.resolve({
                ok: true,
                status: 200,
                text: async () => Promise.reject(new Error('read!')),
                headers: { get: (name: string) => (name === 'content-length' ? String(limit + 1) : null) },
            }),
        );
        const byBody: Fetch = answering(async () =>
            Promise.resolve({
                ok: true,
                status: 200,
                text: async () => Promise.reject(new Error('read!')),
                body: new Blob([large]).stream(),
            }),
        );
        const byText: Fetch = answering(async () =>
            Promise.resolve({ ok: true, status: 200, text: async () => Promise.resolve(large) }),
        );

        const byBuffer = answering(async () =>
            Promise.resolve({
                ok: true,
                status: 200,
                text: async () => Promise.resolve('{}'),
                arrayBuffer: async () => Promise.resolve(new ArrayBuffer(limit + 1)),
            }),
        );
        for (const given of [byHeader, byBody, byText, byBuffer]) {
            const only = TrustAnchor.create('QA', ['https://down.example/RNs/QA'], scanned.keys, scanned.minConsensus);
            await expect(
                new POIClient(only, { fetch: given, maxResponseSize: limit }).chargingStation(
                    { evseId: 'DE*GEF*E1*1' },
                    { at: AT },
                ),
            ).rejects.toThrow(`https://down.example/RNs/QA: The answer is larger than ${String(limit)} bytes!`);
            expect(
                (
                    await new POIClient(anchor, { fetch: given, maxResponseSize: limit }).chargingStation(
                        { evseId: 'DE*GEF*E1*1' },
                        { at: AT },
                    )
                ).source,
            ).toBe('https://open.charging.cloud/RNs/QA');
        }
    });

    it('reads JSON only, by its Content-Type where there is one', async () => {
        const html: Fetch = answering(async () =>
            Promise.resolve({
                ok: true,
                status: 200,
                text: async () => Promise.resolve('{}'),
                headers: { get: (name: string) => (name === 'content-type' ? 'text/html; charset=utf-8' : null) },
            }),
        );
        const only = TrustAnchor.create('QA', ['https://down.example/RNs/QA'], scanned.keys, scanned.minConsensus);

        await expect(new POIClient(only, { fetch: html }).chargingStation({ evseId: 'DE*GEF*E1*1' }, { at: AT })).rejects.toThrow(
            "https://down.example/RNs/QA: The content type 'text/html; charset=utf-8' is not JSON!",
        );

        const ldJSON: Fetch = async (url, init) => {
            const answer = await fetch(url, init);
            return {
                ...answer,
                headers: { get: (name: string) => (name === 'content-type' ? 'application/ld+json; charset=utf-8' : null) },
            };
        };
        expect(
            (await new POIClient(anchor, { fetch: ldJSON }).chargingStation({ evseId: 'DE*GEF*E1*1' }, { at: AT })).source,
        ).toBe('https://open.charging.cloud/RNs/QA');
    });

    it('asks no further server once the caller aborts, and throws its reason', async () => {
        const controller = new AbortController();
        const asked: string[] = [];
        const aborting: Fetch = async (url, init) => {
            asked.push(url);
            controller.abort(new Error('The app closed the view.'));
            return new Promise((_, reject) => {
                init?.signal?.addEventListener('abort', () => {
                    reject(new Error('aborted'));
                });
            });
        };

        await expect(
            new POIClient(anchor, { fetch: aborting }).chargingStation(
                { evseId: 'DE*GEF*E1*1' },
                { at: AT, signal: controller.signal },
            ),
        ).rejects.toThrow('The app closed the view.');
        expect(asked).toEqual(['https://down.example/RNs/QA/EVSEs/DE*GEF*E1*1/proof']);
    });

    it('refuses limits that are none', () => {
        expect(() => new POIClient(anchor, { fetch, timeout: 0 })).toThrow(
            'The timeout must be a positive number of milliseconds!',
        );
        expect(() => new POIClient(anchor, { fetch, maxResponseSize: -1 })).toThrow(
            'The maximum response size must be a positive number of bytes!',
        );
    });
});
