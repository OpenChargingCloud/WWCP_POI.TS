import { expect, test } from 'vitest';
import { AT, readText } from './helpers.ts';
import { anchorPQ } from './qa.ts';
import {
    POIClient,
    TrustAnchor,
    VerificationBudget,
    parseJSON,
    verifyChargingStation,
    type ClientBudgetOptions,
    type Fetch,
} from '../src/index.ts';

const id = { evseId: 'DE*GEF*E1*1' };
const proof = readText('proofs/QA-proof-station-DE_GEF_S1.json');
const prices = readText('published/QA-epoch-2-checkpoint-0-priceStatements.json');
const bytes = (text: string): number => new TextEncoder().encode(text).length;
const size = bytes(proof) + bytes(prices);
const urls = ['https://a.example/RNs/QA', 'https://b.example/RNs/QA', 'https://c.example/RNs/QA'];
const anchor = TrustAnchor.create('QA', urls, anchorPQ.keys, anchorPQ.minConsensus);

function jsonResponse(body: string | ReadableStream<Uint8Array>): Response {
    return new Response(body, { headers: { 'content-type': 'application/json' } });
}

function client(budget: ClientBudgetOptions, calls: string[], fail = false): POIClient {
    const fetch: Fetch = async url => {
        calls.push(url);
        if (fail && url.startsWith('https://a.')) return Promise.resolve(jsonResponse('[]'));
        return Promise.resolve(jsonResponse(url.endsWith('/proof') ? proof : prices));
    };
    return new POIClient(anchor, { budget, fetch, retainOriginalBytes: true });
}

test('verifies every configured origin and selects only a complete supported response', async () => {
    const calls: string[] = [];
    const result = await client({ maxRequests: 5, maxTotalBytes: 2 * size + 2 }, calls, true).compareChargingStation(id, {
        at: AT,
    });
    expect(calls).toHaveLength(5);
    expect(result.status).toBe('agreed');
    expect(result.supporting).toEqual(urls.slice(1));
    expect(result.selected?.source).toBe(urls[1]);
    expect(result.selected?.originalBytes?.chargingStationProof.length).toBe(bytes(proof));
    expect(result.observations).toHaveLength(2);
    expect(result.failures[0]?.source).toBe(urls[0]);
    const second = await client({}, [], true).compareChargingStation(id, { before: result.state, at: AT, minimumSources: 3 });
    expect(second.status).toBe('insufficient');
    expect(second.selected).toBeUndefined();
    expect(second.state.heads).toEqual(result.state.heads);
});

test('retains a verified station after a failed price query without counting a complete vote', async () => {
    const fetch: Fetch = async url =>
        Promise.resolve(jsonResponse(url.endsWith('/proof') ? proof : url.startsWith('https://c.') ? prices : '{}'));
    const result = await new POIClient(anchor, { fetch }).compareChargingStation(id, { at: AT });
    expect(result.status).toBe('insufficient');
    expect(result.observations).toHaveLength(3);
    expect(result.supporting).toEqual(urls.slice(2));
    expect(result.state.heads).toEqual({});
    expect(result.failures).toHaveLength(2);
});

test('shares HTTP request and byte limits across failover and leaves simultaneous calls independent', async () => {
    const calls: string[] = [];
    const exact = client({ maxRequests: 3, maxTotalBytes: size + 2 }, calls, true);
    const results = await Promise.all([exact.chargingStation(id, { at: AT }), exact.chargingStation(id, { at: AT })]);
    expect(results.map(result => result.source)).toEqual([urls[1], urls[1]]);
    expect(calls).toHaveLength(6);
    for (const budget of [{ maxRequests: 2 }, { maxTotalBytes: size + 1 }]) {
        const requests: string[] = [];
        await expect(client(budget, requests, true).chargingStation(id, { at: AT })).rejects.toMatchObject({
            reasonCode: 'RESOURCE_LIMIT_EXCEEDED',
        });
        expect(requests).toHaveLength('maxRequests' in budget ? 2 : 3);
    }
    await expect(client({ maxRequests: 4 }, []).compareChargingStation(id, { at: AT })).rejects.toMatchObject({
        reasonCode: 'RESOURCE_LIMIT_EXCEEDED',
    });
});

test('never resets cryptographic work after a valid proof with a failed price download', async () => {
    const budget = new VerificationBudget();
    budget.run(() => verifyChargingStation(anchor, parseJSON(proof), { ...id, at: AT }));
    const calls: string[] = [];
    const fetch: Fetch = async url => {
        calls.push(url);
        if (url.endsWith('/priceStatements')) throw new Error('offline');
        return Promise.resolve(jsonResponse(proof));
    };
    const limited = new POIClient(anchor, { fetch, budget: { limits: { maxHashes: budget.usage.hashes } } });
    await expect(limited.chargingStation(id, { at: AT })).rejects.toMatchObject({ reasonCode: 'VERIFICATION_BUDGET_EXCEEDED' });
    expect(calls).toHaveLength(3);
});

test('stops at the shared deadline even during failover or an unresponsive fetch', async () => {
    let now = 0;
    const calls: string[] = [];
    const fetch: Fetch = async url => {
        calls.push(url);
        now += 5;
        return Promise.reject(new Error('offline'));
    };
    const limit = { limits: { maxVerificationTimeMs: 10 } };
    const timed = new POIClient(anchor, { fetch, budget: { ...limit, clock: (): number => now } });
    await expect(timed.offers(id.evseId)).rejects.toMatchObject({ reasonCode: 'VERIFICATION_TIMEOUT' });
    expect(calls).toHaveLength(2);
    const hanging = new POIClient(anchor, { fetch: async (): Promise<never> => new Promise(() => undefined), budget: limit });
    await expect(hanging.compareChargingStation(id)).rejects.toMatchObject({ reasonCode: 'VERIFICATION_TIMEOUT' });
});

test('stops a streaming adapter at the first excess byte and respects pre-cancellation', async () => {
    let cancelled = false;
    let requests = 0;
    const fetch: Fetch = async () => {
        requests++;
        return Promise.resolve(
            jsonResponse(
                new ReadableStream<Uint8Array>({
                    pull(controller): void {
                        controller.enqueue(new Uint8Array(2));
                    },
                    cancel(): void {
                        cancelled = true;
                    },
                }),
            ),
        );
    };
    const limited = new POIClient(anchor, { fetch, budget: { maxTotalBytes: 3 } });
    await expect(limited.statusStatements(id)).rejects.toMatchObject({ reasonCode: 'RESOURCE_LIMIT_EXCEEDED' });
    expect(cancelled).toBe(true);
    const reason = new Error('cancelled');
    await expect(limited.chargingStation(id, { signal: AbortSignal.abort(reason) })).rejects.toBe(reason);
    expect(requests).toBe(1);
    await expect(client({ maxRequests: -1 }, []).chargingStation(id)).rejects.toMatchObject({ reasonCode: 'INVALID_POLICY' });
    await expect(client({ limits: { maxDocumentBytes: 1 } }, []).offers(id.evseId)).rejects.toMatchObject({
        reasonCode: 'DOCUMENT_TOO_LARGE',
    });
});
