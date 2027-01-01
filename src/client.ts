/*
 * Copyright (c) 2014-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of WWCP POI TS <https://github.com/OpenChargingCloud/WWCP_POI.TS>
 *
 * Licensed under the Affero GPL license, Version 3.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.gnu.org/licenses/agpl.html
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import { decodeJSONBytes, parseJSON } from './json/parse.ts';
import type { JSONValue } from './json/value.ts';
import { TrustAnchor } from './proofs/trustAnchor.ts';
import {
    verifyChargingStation,
    verifyPriceHistory,
    verifyStationWithProof,
    verifyStatusStatements,
    type VerifiedChargingStation,
    type VerifiedPrice,
    type VerifiedStatus,
} from './verifier/chargingStation.ts';
import { seenBy, takeVersions, type LastSeenVersions } from './verifier/lastSeenVersions.ts';
import type { MeasurementKeySource } from './verifier/measurementKeys.ts';
import { verifyChargingTariffOffers, type VerifiedChargingTariffOffers } from './verifier/offers.ts';
import {
    qiDigitalBodyIds,
    qiDigitalLaboratoryIds,
    verifyQIDigitalBundle,
    type QIDigitalBundlePolicy,
    type VerifiedQIDigitalBundle,
} from './verifier/qiDigital.ts';
import {
    MAX_TRUST_LIST_SIZE,
    TrustListCuratorAnchor,
    verifyTrustList,
    type TrustListChainState,
    type VerifiedTrustList,
} from './verifier/trustList.ts';
import { verifyAbsenceProof, type AbsenceProofQuery, type VerifiedAbsenceProof } from './verifier/absenceProof.ts';
import type { HashAlgorithm } from './crypto/hash.ts';
import { Operation, VerificationBudget, type VerificationLimits } from './verificationBudget.ts';
import { prettyJSON } from './json/canonical.ts';
import {
    emptyObservedVersions,
    priceVersionObservation,
    type ObservedVersions,
    type VersionObservation,
} from './verifier/observedVersions.ts';
import { compareSourceHeads, type SourceComparison, type SourceHeads } from './verifier/sourceHeads.ts';
import { isInterrupted, POIError } from './errors.ts';

/**
 * The `fetch` this client uses: the global one by default, any compatible one otherwise. Where its answer has `headers`,
 * their `Content-Type` and `Content-Length` are checked; where it has a `body`, it is read only up to the size limit.
 */
export type Fetch = (
    url: string,
    init?: { headers?: Record<string, string>; signal?: AbortSignal; redirect?: 'error' },
) => Promise<{
    redirected?: boolean;
    ok: boolean;
    status: number;
    text(): Promise<string>;
    arrayBuffer?(): Promise<ArrayBuffer>;
    headers?: { get(name: string): string | null };
    body?: ReadableStream<Uint8Array> | null;
}>;

/** How long the client waits for each document, in milliseconds, unless told otherwise. */
export const DEFAULT_TIMEOUT = 30_000;

/** How large a document the client reads, in bytes, unless told otherwise. */
export const DEFAULT_MAX_RESPONSE_SIZE = 16 * 1024 * 1024;

/** What the client fetches with, and the limits of what it waits for and reads. */
export interface POIClientOptions {
    /** The `fetch` to use: the global one by default. */
    readonly fetch?: Fetch;
    /** One deadline and cumulative transport and verification limits per public method call. */
    readonly budget?: ClientBudgetOptions;
    /** How long to wait for each document, in milliseconds, `DEFAULT_TIMEOUT` by default; `Infinity` waits as long as it takes. */
    readonly timeout?: number;
    /** How large a document to read, in bytes, `DEFAULT_MAX_RESPONSE_SIZE` by default. */
    readonly maxResponseSize?: number;
    /** Return the exact downloaded JSON bodies. A text-only fetch cannot provide this evidence. */
    readonly retainOriginalBytes?: boolean;
}

export interface ClientBudgetOptions {
    readonly maxRequests?: number;
    readonly maxTotalBytes?: number;
    readonly limits?: VerificationLimits;
    readonly clock?: () => number;
}

class ClientOperation extends Operation {
    private shareEnd = Infinity;
    private bytes = 0;
    private requests = 0;
    private readonly maxRequests: number;
    private readonly maxTotalBytes: number;

    constructor(
        options: ClientBudgetOptions,
        signal?: AbortSignal,
        public readonly comparing = false,
    ) {
        super(new VerificationBudget({ limits: options.limits }).limits, { signal, clock: options.clock });
        this.maxRequests = options.maxRequests ?? 32;
        this.maxTotalBytes = options.maxTotalBytes ?? 64 * 1024 * 1024;
        for (const limit of [this.maxRequests, this.maxTotalBytes])
            if (!Number.isSafeInteger(limit) || limit < 0)
                throw new POIError('Invalid transport budget', { code: 'INVALID_POLICY' });
        rethrowIfAborted(signal);
        this.poll();
    }

    /** Gives the next one of the servers left an equal share of the time left, so that one not answering leaves the others theirs. */
    public share(servers: number): void {
        this.poll();
        const { maxVerificationTimeMs } = this.limits;
        this.shareEnd = servers > 1 ? this.elapsed + (maxVerificationTimeMs - this.elapsed) / servers : maxVerificationTimeMs;
    }

    /** What is left of the time of the whole call, and of the share of the server asked. */
    public begin(): { readonly remaining: number; readonly share: number } {
        this.poll();
        const share = this.shareEnd - this.elapsed;
        if (share <= 0) throw shareUsedUp();
        if (++this.requests > this.maxRequests) throw new POIError('Exceeded maxRequests', { code: 'RESOURCE_LIMIT_EXCEEDED' });
        return { remaining: this.limits.maxVerificationTimeMs - this.elapsed, share };
    }

    public charge(bytes: number, documentSize: number): void {
        this.ensure('maxDocumentBytes', documentSize);
        this.bytes += bytes;
        if (this.bytes > this.maxTotalBytes) throw new POIError('Exceeded maxTotalBytes', { code: 'RESOURCE_LIMIT_EXCEEDED' });
    }

    public retry(error: unknown, signal?: AbortSignal): void {
        rethrowIfAborted(signal);
        this.poll();
        if (isInterrupted(error)) throw error;
    }
}

function shareUsedUp(): POIError {
    return new POIError('The server did not answer in its share of the time all URLs are asked for.');
}

interface Limits {
    readonly budget: ClientBudgetOptions;
    readonly timeout: number;
    readonly maxResponseSize: number;
    readonly retainOriginalBytes: boolean;
}

function limitsOf(options: POIClientOptions): Limits {
    const timeout = options.timeout ?? DEFAULT_TIMEOUT;
    const maxResponseSize = options.maxResponseSize ?? DEFAULT_MAX_RESPONSE_SIZE;

    if (Number.isNaN(timeout) || timeout <= 0) throw new POIError('The timeout must be a positive number of milliseconds!');

    if (!Number.isSafeInteger(maxResponseSize) || maxResponseSize <= 0)
        throw new POIError('The maximum response size must be a positive number of bytes!');

    return { budget: options.budget ?? {}, timeout, maxResponseSize, retainOriginalBytes: options.retainOriginalBytes ?? false };
}

function fetchOf(options: POIClientOptions): Fetch {
    const fetch = options.fetch ?? (globalThis as { fetch?: Fetch }).fetch;

    if (fetch === undefined) throw new POIError('No fetch is given, and this platform has none!');

    return fetch;
}

interface Download {
    readonly text: string;
    readonly bytes?: Uint8Array;
}

const JSON_CONTENT_TYPE = /^application\/(?:[\w.-]+\+)?json\s*(?:;|$)/i;

/**
 * Downloads the text of a JSON document: within the timeout, and only up to the size limit, before anything parses it.
 * The caller's `signal` aborts it as well.
 */
async function download(
    fetch: Fetch,
    url: string,
    limits: Limits,
    operation: ClientOperation,
    signal?: AbortSignal,
): Promise<Download> {
    rethrowIfAborted(signal);
    const { remaining, share } = operation.begin();
    const controller = new AbortController();
    const onAbort = (): void => {
        controller.abort(signal?.reason);
    };

    if (signal?.aborted === true) controller.abort(signal.reason);
    else signal?.addEventListener('abort', onAbort, { once: true });

    const timer = setTimeout(
        () => {
            controller.abort(
                share > limits.timeout
                    ? new POIError('No answer within ' + String(limits.timeout) + ' ms!')
                    : share < remaining
                      ? shareUsedUp()
                      : new POIError('Verification reached maxVerificationTimeMs', { code: 'VERIFICATION_TIMEOUT' }),
            );
        },
        Math.min(2_147_483_647, Math.ceil(share), limits.timeout),
    );

    // Also where a fetch does not listen to its signal, the download ends with it.
    const aborted = new Promise<never>((_, reject) => {
        if (controller.signal.aborted) reject(controller.signal.reason as Error);
        else
            controller.signal.addEventListener(
                'abort',
                () => {
                    reject(controller.signal.reason as Error);
                },
                { once: true },
            );
    });

    try {
        const body = await Promise.race([aborted, read(fetch, url, limits.maxResponseSize, controller.signal, operation)]);
        operation.poll();
        if (typeof body === 'string') {
            if (limits.retainOriginalBytes) throw new POIError('Original bytes unavailable from a text-only response!');
            return { text: body };
        }

        const text = operation.run(() => decodeJSONBytes(body));
        return limits.retainOriginalBytes ? { text, bytes: body } : { text };
    } finally {
        clearTimeout(timer);
        signal?.removeEventListener('abort', onAbort);
    }
}

async function read(
    fetch: Fetch,
    url: string,
    maxResponseSize: number,
    signal: AbortSignal,
    operation: ClientOperation,
): Promise<Uint8Array | string> {
    const response = await fetch(url, {
        headers: { Accept: 'application/json' },
        signal,
        ...(operation.comparing ? { redirect: 'error' } : {}),
    });
    const tooLarge = (): POIError => new POIError('The answer is larger than ' + String(maxResponseSize) + ' bytes!');
    try {
        if (operation.comparing && response.redirected === true)
            throw new POIError('Redirected response during source comparison');

        rethrowIfAborted(signal);
        operation.poll();
        if (!response.ok) throw new POIError(`HTTP ${String(response.status)}`);

        const contentType = response.headers?.get('content-type') ?? null;
        if (contentType !== null && !JSON_CONTENT_TYPE.test(contentType))
            throw new POIError(`The content type '${contentType}' is not JSON!`);

        const contentLength = response.headers?.get('content-length') ?? null;
        if (contentLength !== null && Number(contentLength) > maxResponseSize) throw tooLarge();
    } catch (error) {
        void response.body?.cancel().catch(() => undefined);
        throw error;
    }

    const body = response.body ?? null;

    if (body === null) {
        if (response.arrayBuffer !== undefined) {
            const buffer = await response.arrayBuffer();
            rethrowIfAborted(signal);
            operation.charge(buffer.byteLength, buffer.byteLength);
            if (buffer.byteLength > maxResponseSize) throw tooLarge();
            return new Uint8Array(buffer.slice(0));
        }

        // Compatibility with adapters that only expose already decoded text.
        const text = await response.text();
        rethrowIfAborted(signal);
        const length = new TextEncoder().encode(text).length;
        operation.charge(length, length);
        if (length > maxResponseSize) throw tooLarge();
        return text;
    }

    const reader = body.getReader();
    const chunks: Uint8Array[] = [];
    let size = 0;

    const cancel = (): void => {
        void reader.cancel().catch(() => undefined);
    };
    signal.addEventListener('abort', cancel, { once: true });
    try {
        for (;;) {
            const { done, value } = await reader.read();
            rethrowIfAborted(signal);
            if (done) break;
            size += value.length;
            operation.charge(value.length, size);
            if (size > maxResponseSize) throw tooLarge();
            if (value.length > 0) chunks.push(new Uint8Array(value));
        }
    } catch (error) {
        cancel();
        throw error;
    } finally {
        signal.removeEventListener('abort', cancel);
        reader.releaseLock();
    }

    const bytes = new Uint8Array(size);
    let at = 0;
    for (const chunk of chunks) {
        bytes.set(chunk, at);
        at += chunk.length;
    }

    return bytes;
}

/** Where the caller aborted, nothing more is asked: its reason is thrown, not counted as a server's failure. */
function rethrowIfAborted(signal: AbortSignal | undefined): void {
    if (signal?.aborted === true) throw signal.reason;
}

/** What an app gets for a charging station it selected: checked, and kept as it came, as evidence. */
export interface CheckedChargingStation {
    readonly originalBytes?: { readonly chargingStationProof: Uint8Array; readonly priceStatements: Uint8Array };
    readonly station: VerifiedChargingStation;
    /** The current price statements of the pool, the station and its EVSEs, by `EntityType:EntityId`. */
    readonly prices: ReadonlyMap<string, VerifiedPrice>;
    /** When it was checked. */
    readonly checkedAt: string;
    /** The server it came from. */
    readonly source: string;
    /** Parsed JSON documents for replay with verifyEvidence. */
    readonly documents: { readonly chargingStationProof: JSONValue; readonly priceStatements: JSONValue };
    /** With `lastSeen`: the answers passed over before this one, as they are older than what was seen, or contradict it. */
    readonly outdatedAnswers?: readonly OutdatedAnswer[];
}

/**
 * An answer of a server that is validly signed and yet older than what was seen before (`LastSeenVersions`), or something
 * else in its place. Its server may be just behind, or keep something back: worth telling whoever runs it.
 */
export interface OutdatedAnswer {
    /** The server it came from. */
    readonly source: string;
    /** What is older, or contradicts what was seen. */
    readonly description: string;
}

/** No server gave what verifies, and at least one gave something older than what was seen before, or contradicting it. */
export class OutdatedAnswersError extends POIError {
    public readonly outdatedAnswers: readonly OutdatedAnswer[];

    constructor(message: string, outdatedAnswers: readonly OutdatedAnswer[]) {
        super(message);
        this.name = 'OutdatedAnswersError';
        this.outdatedAnswers = outdatedAnswers;
    }
}

export interface StationQuery {
    readonly at?: number | Date | string;
    readonly conformityAssessmentBodyIds?: readonly string[];
    readonly calibrationLaboratoryIds?: readonly string[];
    readonly signal?: AbortSignal;
}

export interface ComparedChargingStation extends SourceComparison {
    readonly selected?: CheckedChargingStation;
    readonly observations: readonly SourceHeads[];
    readonly failures: readonly { source: string; error: string }[];
}

/** What an app gets for the charging tariff offers at an EVSE: checked, and kept as it came, as evidence. */
export interface CheckedChargingTariffOffers {
    readonly originalBytes?: { readonly offerProof: Uint8Array };
    readonly offers: VerifiedChargingTariffOffers;
    readonly checkedAt: string;
    readonly source: string;
    readonly documents: { readonly offerProof: JSONValue };
}

/** What an app (`ChargyWebApp`) gets when verifying QI-Digital metrological documents against a live station proof. */
export interface CheckedQIDigitalBundle {
    readonly originalBytes?: { readonly chargingStationProof: Uint8Array };
    readonly bundle: VerifiedQIDigitalBundle;
    readonly station: VerifiedChargingStation;
    readonly checkedAt: string;
    readonly source: string;
    readonly documents: {
        readonly chargingStationProof: JSONValue;
        readonly qiDigitalDocuments: readonly (JSONValue | string)[];
        readonly qiDigitalXMLDocuments: readonly string[];
    };
}

/** What an app gets when fetching and verifying CPO-signed operational status statements for a station or EVSE (12.6, 14.11). */
export interface CheckedStatusStatements {
    readonly originalBytes?: { readonly chargingStationProof: Uint8Array; readonly statusStatements: Uint8Array };
    readonly station: VerifiedChargingStation;
    /** Active verified status statement of each entity at `checkedAt`, by `EntityType:EntityId`. */
    readonly statuses: ReadonlyMap<string, VerifiedStatus>;
    readonly checkedAt: string;
    readonly source: string;
    readonly documents: { readonly chargingStationProof: JSONValue; readonly statusStatements: JSONValue };
}

/** What an app (`ChargyWebApp`) gets when fetching and verifying a curator-signed trust and witness discovery list (13.4). */
export interface CheckedTrustList {
    readonly originalBytes?: { readonly trustList: Uint8Array };
    readonly verified: VerifiedTrustList;
    readonly checkedAt: string;
    readonly source: string;
    readonly documents: { readonly trustList: JSONValue };
}

/** What an app gets when fetching and verifying a general proof of absence (8.4, 8.8 p. 5, 14.12). */
export interface CheckedAbsenceProof {
    readonly originalBytes?: { readonly absenceProof: Uint8Array };
    readonly absence: VerifiedAbsenceProof;
    readonly checkedAt: string;
    readonly source: string;
    readonly documents: { readonly absenceProof: JSONValue };
}

/**
 * Downloads what an app needs to show a charging station and its prices, from the servers of a roaming network its trust
 * anchor names (SPECIFICATION.md sections 8.4, 8.6 and 12.5), and checks it against the trust anchor: the proof of the
 * charging station and the current price statements of its pool, its station and its EVSEs. No server needs to be trusted:
 * where one does not answer, or answers with something that does not verify, the next one is asked.
 */
export class POIClient {
    private readonly anchor: TrustAnchor;
    private readonly fetch: Fetch;
    private readonly limits: Limits;

    constructor(trustAnchor: TrustAnchor | string, options: POIClientOptions = {}) {
        this.anchor = typeof trustAnchor === 'string' ? TrustAnchor.parse(trustAnchor) : trustAnchor;
        this.fetch = fetchOf(options);
        this.limits = limitsOf(options);
    }

    public get trustAnchor(): TrustAnchor {
        return this.anchor;
    }

    /**
     * The path of the proof of a charging station, asking for the conformity assessment bodies and the calibration
     * laboratories named, each list trimmed and without empty identifications (SPECIFICATION.md 8.4).
     */
    private static proofPath(
        base: string,
        conformityAssessmentBodyIds: readonly string[],
        calibrationLaboratoryIds: readonly string[],
    ): string {
        const query = [
            ['conformityAssessmentBodyIds', conformityAssessmentBodyIds],
            ['calibrationLaboratoryIds', calibrationLaboratoryIds],
        ] as const;
        const parts = query
            .map(([name, ids]) => [name, ids.map(item => item.trim()).filter(item => item.length > 0)] as const)
            .filter(([, ids]) => ids.length > 0)
            .map(([name, ids]) => `${name}=${encodeURIComponent(ids.join(','))}`);

        return parts.length > 0 ? `${base}/proof?${parts.join('&')}` : `${base}/proof`;
    }

    /** Gets a JSON document below the given URL of the roaming network. */
    private async get(
        operation: ClientOperation,
        url: string,
        path: string,
        signal?: AbortSignal,
    ): Promise<{ value: JSONValue; bytes?: Uint8Array }> {
        const { text, bytes } = await download(this.fetch, url.replace(/\/+$/, '') + path, this.limits, operation, signal);
        return { value: operation.run(() => parseJSON(text)), bytes };
    }

    /**
     * The charging station of the given EVSE (or the given charging station), with its prices, checked at `at`, now by
     * default: `GET ~/RNs/{RN_Id}/EVSEs/{EVSE_Id}/proof` and `…/priceStatements`, or `~/RNs/{RN_Id}/CSs/{CS_Id}/…`.
     *
     * With the latest versions the caller saw (`lastSeen`), a server giving older ones, or none in their place, is passed
     * over as well and named in `outdatedAnswers`, or in an `OutdatedAnswersError` where no other one is left; what is given
     * is remembered in them. Several servers need not agree. For what is asked about now, not about the past.
     */
    public async chargingStation(
        id: { evseId: string } | { chargingStationId: string },
        options: StationQuery & { readonly lastSeen?: LastSeenVersions } = {},
    ): Promise<CheckedChargingStation> {
        const operation = new ClientOperation(this.limits.budget, options.signal);
        const at = options.at ?? Date.now();
        const errors: string[] = [];
        const outdated: OutdatedAnswer[] = [];
        for (const [index, source] of this.anchor.urls.entries()) {
            operation.share(this.anchor.urls.length - index);
            try {
                const checked = await this.stationAt(operation, source, id, at, options, undefined, options.lastSeen);
                return options.lastSeen === undefined ? checked : { ...checked, outdatedAnswers: outdated };
            } catch (e) {
                operation.retry(e, options.signal);
                if (e instanceof OutdatedAnswersError) outdated.push(...e.outdatedAnswers);
                errors.push(source + ': ' + (e instanceof Error ? e.message : String(e)));
            }
        }
        const message =
            "No server of the roaming network '" +
            this.anchor.id +
            "' gave a proof and price statements that verify: " +
            errors.join('; ');
        throw outdated.length > 0 ? new OutdatedAnswersError(message, outdated) : new POIError(message);
    }

    /** Compare every configured origin, with one vote per origin and no fallback on contradiction. */
    public async compareChargingStation(
        id: { evseId: string } | { chargingStationId: string },
        options: StationQuery & { before?: ObservedVersions; minimumSources?: number } = {},
    ): Promise<ComparedChargingStation> {
        const operation = new ClientOperation(this.limits.budget, options.signal, true);
        const { minimumSources = 2, before = emptyObservedVersions() } = options;
        if (!Number.isSafeInteger(minimumSources) || minimumSources < 1)
            throw new POIError('Invalid minimum source count', { code: 'INVALID_POLICY' });
        const at = options.at === undefined ? Date.now() : new Date(options.at).getTime();
        if (!Number.isFinite(at)) throw new POIError('Invalid comparison time');
        const target = { ...id };
        const sources = new Map<string, string>();
        for (const source of this.anchor.urls) {
            const { origin } = new URL(source);
            if (!sources.has(origin)) sources.set(origin, source);
        }
        const observations: SourceHeads[] = [];
        const failures: { source: string; error: string }[] = [];
        const answers = new Map<string, CheckedChargingStation>();
        for (const [index, source] of [...sources.values()].entries()) {
            operation.share(sources.size - index);
            try {
                answers.set(source, await this.stationAt(operation, source, target, at, options, observations));
            } catch (e) {
                operation.retry(e, options.signal);
                failures.push({ source, error: e instanceof Error ? e.message : String(e) });
            }
        }
        const comparison = operation.run(() => compareSourceHeads(before, observations, at, minimumSources));
        const first = comparison.supporting[0];
        const selected = comparison.status === 'agreed' && first !== undefined ? answers.get(first) : undefined;
        return { ...comparison, observations, failures, ...(selected === undefined ? {} : { selected }) };
    }

    private async stationAt(
        operation: ClientOperation,
        source: string,
        id: { evseId: string } | { chargingStationId: string },
        at: number | Date | string,
        options: StationQuery,
        observations?: SourceHeads[],
        lastSeen?: LastSeenVersions,
    ): Promise<CheckedChargingStation> {
        // As it was when this server was asked: it is not behind where another call sees something new meanwhile.
        const before = lastSeen === undefined ? undefined : seenBy(lastSeen);
        const base =
            'evseId' in id ? '/EVSEs/' + encodeURIComponent(id.evseId) : '/CSs/' + encodeURIComponent(id.chargingStationId);
        const proofPath = POIClient.proofPath(
            base,
            options.conformityAssessmentBodyIds ?? [],
            options.calibrationLaboratoryIds ?? [],
        );
        const proof = await this.get(operation, source, proofPath, options.signal);
        const { station, verified } = operation.run(() =>
            verifyStationWithProof(this.anchor, proof.value, {
                at,
                ...('evseId' in id ? { evseId: id.evseId } : { chargingStationId: id.chargingStationId }),
            }),
        );
        const head: VersionObservation | undefined =
            observations === undefined
                ? undefined
                : {
                      kind: 'station',
                      chain: 'network',
                      epoch: '',
                      position: station.revision,
                      digest: station.commitId,
                      original: prettyJSON(proof.value),
                  };
        if (head !== undefined) observations?.push({ source, station: head });
        const statements = await this.get(operation, source, base + '/priceStatements', options.signal);
        return operation.run(() => {
            const { current: prices, chains } = verifyPriceHistory(station, statements.value, { at });
            if (observations !== undefined && head !== undefined) {
                const predecessors: VersionObservation[] = [];
                for (const [key, { statement }] of prices)
                    for (const prior of chains.get(key) ?? [])
                        if (prior.sequence < statement.sequence) predecessors.push(priceVersionObservation(prior));
                observations[observations.length - 1] = {
                    source,
                    station: head,
                    predecessors,
                    prices: [...prices.values()].map(price => priceVersionObservation(price.statement)),
                };
            }
            if (lastSeen !== undefined && before !== undefined) {
                const outdated = takeVersions(
                    lastSeen,
                    {
                        station,
                        attestations: verified.attestations,
                        chains: chains.values(),
                        evseId: 'evseId' in id ? id.evseId : undefined,
                    },
                    before,
                );
                if (outdated !== undefined) throw new OutdatedAnswersError(outdated, [{ source, description: outdated }]);
            }
            return {
                station,
                prices,
                source,
                checkedAt: new Date(typeof at === 'string' ? Date.parse(at) : at).toISOString(),
                documents: { chargingStationProof: proof.value, priceStatements: statements.value },
                ...(proof.bytes === undefined || statements.bytes === undefined
                    ? {}
                    : { originalBytes: { chargingStationProof: proof.bytes, priceStatements: statements.bytes } }),
            };
        });
    }

    /**
     * The charging tariff offers covering and applying at the given EVSE, optionally including those of an e-mobility
     * provider, checked at `at`, now by default: `GET ~/RNs/{RN_Id}/EVSEs/{EVSE_Id}/offerProof`.
     */
    public async offers(
        evseId: string,
        options: { eMobilityProviderId?: string; at?: number | Date | string; signal?: AbortSignal } = {},
    ): Promise<CheckedChargingTariffOffers> {
        const operation = new ClientOperation(this.limits.budget, options.signal);

        const at = options.at ?? Date.now();
        const query =
            options.eMobilityProviderId !== undefined
                ? `?eMobilityProviderId=${encodeURIComponent(options.eMobilityProviderId)}`
                : '';
        const path = `/EVSEs/${encodeURIComponent(evseId)}/offerProof${query}`;
        const errors: string[] = [];

        for (const [index, source] of this.anchor.urls.entries()) {
            operation.share(this.anchor.urls.length - index);
            try {
                const proof = await this.get(operation, source, path, options.signal);
                const offers = operation.run(() =>
                    verifyChargingTariffOffers(this.anchor, proof.value, {
                        evseId,
                        at,
                        ...(options.eMobilityProviderId !== undefined
                            ? { eMobilityProviderId: options.eMobilityProviderId }
                            : {}),
                    }),
                );

                return {
                    offers,
                    checkedAt: new Date(typeof at === 'string' ? Date.parse(at) : at).toISOString(),
                    source,
                    documents: { offerProof: proof.value },
                    ...(proof.bytes === undefined ? {} : { originalBytes: { offerProof: proof.bytes } }),
                };
            } catch (e) {
                operation.retry(e, options.signal);
                errors.push(`${source}: ${e instanceof Error ? e.message : String(e)}`);
            }
        }

        throw new POIError(
            `No server of the roaming network '${this.anchor.id}' gave an offer proof that verifies: ${errors.join('; ')}`,
        );
    }

    /**
     * Fetches the charging station proof including all conformity assessment bodies referenced by `qiDigitalDocuments`
     * (`?conformityAssessmentBodyIds=`) and all calibration laboratories of its calibration certificates and of the XML
     * calibration certificates of the PTB in `options.xmlDocuments` (`?calibrationLaboratoryIds=`), and verifies the complete QI-Digital bundle against the trust anchor
     * (SPECIFICATION.md sections 8.4 and 14.10; concepts/QIDigital.md).
     */
    public async qiDigital(
        id: { evseId: string } | { chargingStationId: string },
        qiDigitalDocuments: readonly (JSONValue | string)[],
        options: {
            at?: number | Date | string;
            meterSource?: MeasurementKeySource;
            meterId?: string;
            policy?: QIDigitalBundlePolicy;
            /** The XML calibration certificates of the PTB, each its text as it is given. */
            xmlDocuments?: readonly string[];
            signal?: AbortSignal;
        } = {},
    ): Promise<CheckedQIDigitalBundle> {
        const operation = new ClientOperation(this.limits.budget, options.signal);

        const at = options.at ?? Date.now();
        const base =
            'evseId' in id ? `/EVSEs/${encodeURIComponent(id.evseId)}` : `/CSs/${encodeURIComponent(id.chargingStationId)}`;
        const xmlDocuments = options.xmlDocuments ?? [];
        const proofPath = operation.run(() =>
            POIClient.proofPath(
                base,
                qiDigitalBodyIds(qiDigitalDocuments),
                qiDigitalLaboratoryIds(qiDigitalDocuments, xmlDocuments),
            ),
        );
        const errors: string[] = [];

        for (const [index, source] of this.anchor.urls.entries()) {
            operation.share(this.anchor.urls.length - index);
            try {
                const proof = await this.get(operation, source, proofPath, options.signal);
                const station = operation.run(() =>
                    verifyChargingStation(this.anchor, proof.value, {
                        at,
                        ...('evseId' in id ? { evseId: id.evseId } : { chargingStationId: id.chargingStationId }),
                    }),
                );
                const bundle = operation.run(() =>
                    verifyQIDigitalBundle({
                        station,
                        documents: qiDigitalDocuments,
                        ...(xmlDocuments.length > 0 ? { xmlDocuments } : {}),
                        at,
                        ...('evseId' in id ? { evseId: id.evseId } : { chargingStationId: id.chargingStationId }),
                        ...(options.meterSource !== undefined ? { meterSource: options.meterSource } : {}),
                        ...(options.meterId !== undefined ? { meterId: options.meterId } : {}),
                        ...(options.policy !== undefined ? { policy: options.policy } : {}),
                    }),
                );

                return {
                    bundle,
                    station,
                    checkedAt: new Date(typeof at === 'string' ? Date.parse(at) : at).toISOString(),
                    source,
                    documents: { chargingStationProof: proof.value, qiDigitalDocuments, qiDigitalXMLDocuments: xmlDocuments },
                    ...(proof.bytes === undefined ? {} : { originalBytes: { chargingStationProof: proof.bytes } }),
                };
            } catch (e) {
                operation.retry(e, options.signal);
                errors.push(`${source}: ${e instanceof Error ? e.message : String(e)}`);
            }
        }

        throw new POIError(
            `No server of the roaming network '${this.anchor.id}' gave a station proof verifying the QI-Digital documents: ${errors.join('; ')}`,
        );
    }

    /**
     * Fetches the charging station proof and CPO-signed operational status statements for an EVSE or charging station
     * (`GET …/proof` and `GET …/statusStatements`) and verifies them against the trust anchor (SPECIFICATION.md 12.6, 14.11).
     */
    public async statusStatements(
        id: { evseId: string } | { chargingStationId: string },
        options: { at?: number | Date | string; signal?: AbortSignal } = {},
    ): Promise<CheckedStatusStatements> {
        const operation = new ClientOperation(this.limits.budget, options.signal);

        const at = options.at ?? Date.now();
        const base =
            'evseId' in id ? `/EVSEs/${encodeURIComponent(id.evseId)}` : `/CSs/${encodeURIComponent(id.chargingStationId)}`;
        const errors: string[] = [];

        for (const [index, source] of this.anchor.urls.entries()) {
            operation.share(this.anchor.urls.length - index);
            try {
                const proof = await this.get(operation, source, `${base}/proof`, options.signal);
                const station = operation.run(() =>
                    verifyChargingStation(this.anchor, proof.value, {
                        at,
                        ...('evseId' in id ? { evseId: id.evseId } : { chargingStationId: id.chargingStationId }),
                    }),
                );
                const statements = await this.get(operation, source, `${base}/statusStatements`, options.signal);

                return {
                    station,
                    statuses: operation.run(() => verifyStatusStatements(station, statements.value, { at })),
                    checkedAt: new Date(typeof at === 'string' ? Date.parse(at) : at).toISOString(),
                    source,
                    documents: { chargingStationProof: proof.value, statusStatements: statements.value },
                    ...(proof.bytes === undefined || statements.bytes === undefined
                        ? {}
                        : { originalBytes: { chargingStationProof: proof.bytes, statusStatements: statements.bytes } }),
                };
            } catch (e) {
                operation.retry(e, options.signal);
                errors.push(`${source}: ${e instanceof Error ? e.message : String(e)}`);
            }
        }

        throw new POIError(
            `No server of the roaming network '${this.anchor.id}' gave a proof and status statements that verify: ${errors.join('; ')}`,
        );
    }

    /**
     * Fetches a general proof of absence (`GET ~/RNs/{RN_Id}/absenceProof`) and verifies it against the trust anchor
     * (SPECIFICATION.md sections 8.4, 8.8 point 5, and 14.12).
     */
    public async absenceProof(
        query: AbsenceProofQuery,
        options: { at?: number | Date | string; hashAlgorithm?: HashAlgorithm; signal?: AbortSignal } = {},
    ): Promise<CheckedAbsenceProof> {
        const operation = new ClientOperation(this.limits.budget, options.signal);

        const at = options.at ?? Date.now();
        const params: string[] = [];

        if (query.path !== undefined && query.path.length > 0) {
            const pathStr = query.path.map(step => `${step.childArray}:${step.id}`).join('/');
            params.push(`path=${encodeURIComponent(pathStr)}`);
        }

        params.push(`childArray=${encodeURIComponent(query.childArray)}`);
        for (const target of query.targetIds) params.push(`targetId=${encodeURIComponent(target)}`);

        if (options.hashAlgorithm !== undefined) params.push(`hashAlgorithm=${encodeURIComponent(options.hashAlgorithm)}`);

        const reqPath = `/absenceProof?${params.join('&')}`;
        const errors: string[] = [];

        for (const [index, source] of this.anchor.urls.entries()) {
            operation.share(this.anchor.urls.length - index);
            try {
                const proof = await this.get(operation, source, reqPath, options.signal);
                const absence = operation.run(() => verifyAbsenceProof(this.anchor, proof.value, query, { at }));

                return {
                    absence,
                    checkedAt: new Date(typeof at === 'string' ? Date.parse(at) : at).toISOString(),
                    source,
                    documents: { absenceProof: proof.value },
                    ...(proof.bytes === undefined ? {} : { originalBytes: { absenceProof: proof.bytes } }),
                };
            } catch (e) {
                operation.retry(e, options.signal);
                errors.push(`${source}: ${e instanceof Error ? e.message : String(e)}`);
            }
        }

        throw new POIError(
            `No server of the roaming network '${this.anchor.id}' gave a verifying absence proof: ${errors.join('; ')}`,
        );
    }

    /**
     * Downloads and cryptographically verifies a curator-signed trust and witness discovery list across `curator.urls`
     * (or explicit `options.urls`), ready for `reviewTrustList` and `applyTrustListSelection` (SPECIFICATION.md 13.4).
     */
    public static async trustList(
        curatorInput: TrustListCuratorAnchor | string,
        options: {
            urls?: readonly string[];
            at?: number | Date | string;
            previous?: TrustListChainState;
            signal?: AbortSignal;
        } & POIClientOptions = {},
    ): Promise<CheckedTrustList> {
        const operation = new ClientOperation(options.budget ?? {}, options.signal);
        const curator =
            typeof curatorInput === 'string' ? operation.run(() => TrustListCuratorAnchor.parse(curatorInput)) : curatorInput;
        const fetchFn = fetchOf(options);
        const given = limitsOf(options);

        // A trust list is read no further than it may be large (13.4).
        const limits = { ...given, maxResponseSize: Math.min(given.maxResponseSize, MAX_TRUST_LIST_SIZE) };

        const urls = options.urls ?? curator.urls;
        if (urls.length === 0) throw new POIError(`Curator '${curator.issuerId}' specifies no discovery URLs!`);

        const at = options.at ?? Date.now();
        const errors: string[] = [];

        for (const [index, source] of urls.entries()) {
            operation.share(urls.length - index);
            try {
                // The text as it came, so that its size is that of what the curator signed, not of a reserialization.
                const { text, bytes } = await download(fetchFn, source, limits, operation, options.signal);
                const verified = operation.run(() =>
                    verifyTrustList(text, curator, {
                        at,
                        ...(options.previous !== undefined ? { previous: options.previous } : {}),
                    }),
                );

                return {
                    verified,
                    checkedAt: new Date(typeof at === 'string' ? Date.parse(at) : at).toISOString(),
                    source,
                    documents: { trustList: operation.run(() => parseJSON(text)) },
                    ...(bytes === undefined ? {} : { originalBytes: { trustList: bytes } }),
                };
            } catch (e) {
                operation.retry(e, options.signal);
                errors.push(`${source}: ${e instanceof Error ? e.message : String(e)}`);
            }
        }

        throw new POIError(
            `No discovery endpoint of curator '${curator.issuerId}' served a verifying trust list: ${errors.join('; ')}`,
        );
    }
}
