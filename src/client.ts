/*
 * Copyright (c) 2014-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

import { parseJSON }                      from './json/parse.ts';
import type { JSONValue }                 from './json/value.ts';
import { TrustAnchor }                    from './proofs/trustAnchor.ts';
import { verifyChargingStation, verifyPriceStatements, verifyStatusStatements, type VerifiedChargingStation, type VerifiedPrice, type VerifiedStatus } from './verifier/chargingStation.ts';
import type { MeasurementKeySource }      from './verifier/measurementKeys.ts';
import { verifyChargingTariffOffers, type VerifiedChargingTariffOffers } from './verifier/offers.ts';
import { qiDigitalBodyIds, verifyQIDigitalBundle, type QIDigitalBundlePolicy, type VerifiedQIDigitalBundle } from './verifier/qiDigital.ts';
import { TrustListCuratorAnchor, verifyTrustList, type TrustListChainState, type VerifiedTrustList } from './verifier/trustList.ts';
import { verifyAbsenceProof, type AbsenceProofQuery, type VerifiedAbsenceProof } from './verifier/absenceProof.ts';
import type { HashAlgorithm }             from './crypto/hash.ts';
import { POIError }                       from './errors.ts';


/** The `fetch` this client uses: the global one by default, any compatible one otherwise. */
export type Fetch = (url: string, init?: { headers?: Record<string, string>, signal?: AbortSignal }) => Promise<{ ok: boolean, status: number, text(): Promise<string> }>;


/** What an app gets for a charging station it selected: checked, and kept as it came, as evidence. */
export interface CheckedChargingStation {
    readonly station:     VerifiedChargingStation;
    /** The current price statements of the pool, the station and its EVSEs, by `EntityType:EntityId`. */
    readonly prices:      ReadonlyMap<string, VerifiedPrice>;
    /** When it was checked. */
    readonly checkedAt:   string;
    /** The server it came from. */
    readonly source:      string;
    /** The documents as they came, to keep as evidence of the session (see `verifyEvidence`). */
    readonly documents:   { readonly chargingStationProof: JSONValue, readonly priceStatements: JSONValue };
}

/** What an app gets for the charging tariff offers at an EVSE: checked, and kept as it came, as evidence. */
export interface CheckedChargingTariffOffers {
    readonly offers:      VerifiedChargingTariffOffers;
    readonly checkedAt:   string;
    readonly source:      string;
    readonly documents:   { readonly offerProof: JSONValue };
}

/** What an app (`ChargyWebApp`) gets when verifying QI-Digital metrological documents against a live station proof. */
export interface CheckedQIDigitalBundle {
    readonly bundle:      VerifiedQIDigitalBundle;
    readonly station:     VerifiedChargingStation;
    readonly checkedAt:   string;
    readonly source:      string;
    readonly documents:   { readonly chargingStationProof: JSONValue, readonly qiDigitalDocuments: readonly (JSONValue | string)[] };
}

/** What an app gets when fetching and verifying CPO-signed operational status statements for a station or EVSE (12.6, 14.11). */
export interface CheckedStatusStatements {
    readonly station:     VerifiedChargingStation;
    /** Active verified status statement of each entity at `checkedAt`, by `EntityType:EntityId`. */
    readonly statuses:    ReadonlyMap<string, VerifiedStatus>;
    readonly checkedAt:   string;
    readonly source:      string;
    readonly documents:   { readonly chargingStationProof: JSONValue, readonly statusStatements: JSONValue };
}

/** What an app (`ChargyWebApp`) gets when fetching and verifying a curator-signed trust and witness discovery list (13.4). */
export interface CheckedTrustList {
    readonly verified:    VerifiedTrustList;
    readonly checkedAt:   string;
    readonly source:      string;
    readonly documents:   { readonly trustList: JSONValue };
}

/** What an app gets when fetching and verifying a general proof of absence (8.4, 8.8 p. 5, 14.12). */
export interface CheckedAbsenceProof {
    readonly absence:     VerifiedAbsenceProof;
    readonly checkedAt:   string;
    readonly source:      string;
    readonly documents:   { readonly absenceProof: JSONValue };
}


/**
 * Downloads what an app needs to show a charging station and its prices, from the servers of a roaming network its trust
 * anchor names (SPECIFICATION.md sections 8.4, 8.6 and 12.5), and checks it against the trust anchor: the proof of the
 * charging station and the current price statements of its pool, its station and its EVSEs. No server needs to be trusted:
 * where one does not answer, or answers with something that does not verify, the next one is asked.
 */
export class POIClient {

    private readonly anchor: TrustAnchor;
    private readonly fetch:  Fetch;

    constructor(trustAnchor: TrustAnchor | string, options: { fetch?: Fetch } = {}) {

        this.anchor  = typeof trustAnchor === 'string' ? TrustAnchor.parse(trustAnchor) : trustAnchor;

        const global = (globalThis as { fetch?: Fetch }).fetch;
        const fetch  = options.fetch ?? global;

        if (fetch === undefined)
            throw new POIError('No fetch is given, and this platform has none!');

        this.fetch = fetch;

    }

    public get trustAnchor(): TrustAnchor {
        return this.anchor;
    }


    /** Gets a JSON document below the given URL of the roaming network. */
    private async get(url: string, path: string, signal?: AbortSignal): Promise<JSONValue> {

        const response = await this.fetch(url.replace(/\/+$/, '') + path, { headers: { Accept: 'application/json' }, ...(signal !== undefined ? { signal } : {}) });

        if (!response.ok)
            throw new POIError(`HTTP ${response.status}`);

        return parseJSON(await response.text());

    }


    /**
     * The charging station of the given EVSE (or the given charging station), with its prices, checked at `at`, now by
     * default: `GET ~/RNs/{RN_Id}/EVSEs/{EVSE_Id}/proof` and `…/priceStatements`, or `~/RNs/{RN_Id}/CSs/{CS_Id}/…`.
     */
    public async chargingStation(id: { evseId: string } | { chargingStationId: string },
                                 options: { at?: number | Date | string, conformityAssessmentBodyIds?: readonly string[], signal?: AbortSignal } = {}): Promise<CheckedChargingStation> {

        const at        = options.at ?? Date.now();
        const base      = 'evseId' in id ? `/EVSEs/${encodeURIComponent(id.evseId)}` : `/CSs/${encodeURIComponent(id.chargingStationId)}`;
        const bodyIds   = (options.conformityAssessmentBodyIds ?? []).map(item => item.trim()).filter(item => item.length > 0);
        const proofPath = bodyIds.length > 0
                              ? `${base}/proof?conformityAssessmentBodyIds=${encodeURIComponent(bodyIds.join(','))}`
                              : `${base}/proof`;
        const errors:   string[] = [];

        // The servers in their order, the preferred one first: one answering with something that does not verify is just
        // another one not answering.
        for (const source of this.anchor.urls) {

            try {

                const proof       = await this.get(source, proofPath, options.signal);
                const station     = verifyChargingStation(this.anchor, proof, { at, ...('evseId' in id ? { evseId: id.evseId } : { chargingStationId: id.chargingStationId }) });
                const statements  = await this.get(source, `${base}/priceStatements`, options.signal);

                return {
                    station,
                    prices:     verifyPriceStatements(station, statements, { at }),
                    checkedAt:  new Date(typeof at === 'string' ? Date.parse(at) : at).toISOString(),
                    source,
                    documents:  { chargingStationProof: proof, priceStatements: statements },
                };

            }
            catch (e) {
                errors.push(`${source}: ${e instanceof Error ? e.message : String(e)}`);
            }

        }

        throw new POIError(`No server of the roaming network '${this.anchor.id}' gave a proof and price statements that verify: ${errors.join('; ')}`);

    }


    /**
     * The charging tariff offers covering and applying at the given EVSE, optionally including those of an e-mobility
     * provider, checked at `at`, now by default: `GET ~/RNs/{RN_Id}/EVSEs/{EVSE_Id}/offerProof`.
     */
    public async offers(evseId: string,
                        options: { eMobilityProviderId?: string, at?: number | Date | string, signal?: AbortSignal } = {}): Promise<CheckedChargingTariffOffers> {

        const at      = options.at ?? Date.now();
        const query   = options.eMobilityProviderId !== undefined ? `?eMobilityProviderId=${encodeURIComponent(options.eMobilityProviderId)}` : '';
        const path    = `/EVSEs/${encodeURIComponent(evseId)}/offerProof${query}`;
        const errors: string[] = [];

        for (const source of this.anchor.urls) {

            try {

                const proof  = await this.get(source, path, options.signal);
                const offers = verifyChargingTariffOffers(this.anchor, proof, {
                    evseId,
                    at,
                    ...(options.eMobilityProviderId !== undefined ? { eMobilityProviderId: options.eMobilityProviderId } : {}),
                });

                return {
                    offers,
                    checkedAt:  new Date(typeof at === 'string' ? Date.parse(at) : at).toISOString(),
                    source,
                    documents:  { offerProof: proof },
                };

            }
            catch (e) {
                errors.push(`${source}: ${e instanceof Error ? e.message : String(e)}`);
            }

        }

        throw new POIError(`No server of the roaming network '${this.anchor.id}' gave an offer proof that verifies: ${errors.join('; ')}`);

    }


    /**
     * Fetches the charging station proof including all conformity assessment bodies referenced by `qiDigitalDocuments`
     * (`?conformityAssessmentBodyIds=`) and verifies the complete QI-Digital bundle against the trust anchor
     * (SPECIFICATION.md sections 8.4 and 14.10; concepts/QIDigital.md).
     */
    public async qiDigital(id: { evseId: string } | { chargingStationId: string },
                           qiDigitalDocuments: readonly (JSONValue | string)[],
                           options: {
                               at?:          number | Date | string;
                               meterSource?: MeasurementKeySource;
                               meterId?:     string;
                               policy?:      QIDigitalBundlePolicy;
                               signal?:      AbortSignal;
                           } = {}): Promise<CheckedQIDigitalBundle> {

        const at        = options.at ?? Date.now();
        const base      = 'evseId' in id ? `/EVSEs/${encodeURIComponent(id.evseId)}` : `/CSs/${encodeURIComponent(id.chargingStationId)}`;
        const bodyIds   = qiDigitalBodyIds(qiDigitalDocuments);
        const proofPath = bodyIds.length > 0
                              ? `${base}/proof?conformityAssessmentBodyIds=${encodeURIComponent(bodyIds.join(','))}`
                              : `${base}/proof`;
        const errors:   string[] = [];

        for (const source of this.anchor.urls) {

            try {

                const proof   = await this.get(source, proofPath, options.signal);
                const station = verifyChargingStation(this.anchor, proof, {
                    at,
                    ...('evseId' in id ? { evseId: id.evseId } : { chargingStationId: id.chargingStationId }),
                });
                const bundle  = verifyQIDigitalBundle({
                    station,
                    documents: qiDigitalDocuments,
                    at,
                    ...('evseId' in id ? { evseId: id.evseId } : { chargingStationId: id.chargingStationId }),
                    ...(options.meterSource !== undefined ? { meterSource: options.meterSource } : {}),
                    ...(options.meterId     !== undefined ? { meterId:     options.meterId }     : {}),
                    ...(options.policy      !== undefined ? { policy:      options.policy }      : {}),
                });

                return {
                    bundle,
                    station,
                    checkedAt: new Date(typeof at === 'string' ? Date.parse(at) : at).toISOString(),
                    source,
                    documents: { chargingStationProof: proof, qiDigitalDocuments },
                };

            }
            catch (e) {
                errors.push(`${source}: ${e instanceof Error ? e.message : String(e)}`);
            }

        }

        throw new POIError(`No server of the roaming network '${this.anchor.id}' gave a station proof verifying the QI-Digital documents: ${errors.join('; ')}`);

    }


    /**
     * Fetches the charging station proof and CPO-signed operational status statements for an EVSE or charging station
     * (`GET …/proof` and `GET …/statusStatements`) and verifies them against the trust anchor (SPECIFICATION.md 12.6, 14.11).
     */
    public async statusStatements(id: { evseId: string } | { chargingStationId: string },
                                  options: { at?: number | Date | string, signal?: AbortSignal } = {}): Promise<CheckedStatusStatements> {

        const at      = options.at ?? Date.now();
        const base    = 'evseId' in id ? `/EVSEs/${encodeURIComponent(id.evseId)}` : `/CSs/${encodeURIComponent(id.chargingStationId)}`;
        const errors: string[] = [];

        for (const source of this.anchor.urls) {

            try {

                const proof      = await this.get(source, `${base}/proof`, options.signal);
                const station    = verifyChargingStation(this.anchor, proof, {
                    at,
                    ...('evseId' in id ? { evseId: id.evseId } : { chargingStationId: id.chargingStationId }),
                });
                const statements = await this.get(source, `${base}/statusStatements`, options.signal);

                return {
                    station,
                    statuses:   verifyStatusStatements(station, statements, { at }),
                    checkedAt:  new Date(typeof at === 'string' ? Date.parse(at) : at).toISOString(),
                    source,
                    documents:  { chargingStationProof: proof, statusStatements: statements },
                };

            }
            catch (e) {
                errors.push(`${source}: ${e instanceof Error ? e.message : String(e)}`);
            }

        }

        throw new POIError(`No server of the roaming network '${this.anchor.id}' gave a proof and status statements that verify: ${errors.join('; ')}`);

    }


    /**
     * Fetches a general proof of absence (`GET ~/RNs/{RN_Id}/absenceProof`) and verifies it against the trust anchor
     * (SPECIFICATION.md sections 8.4, 8.8 point 5, and 14.12).
     */
    public async absenceProof(query:   AbsenceProofQuery,
                              options: { at?: number | Date | string; hashAlgorithm?: HashAlgorithm; signal?: AbortSignal } = {}): Promise<CheckedAbsenceProof> {

        const at     = options.at ?? Date.now();
        const params: string[] = [];

        if (query.path !== undefined && query.path.length > 0) {
            const pathStr = query.path.map(step => `${step.childArray}:${step.id}`).join('/');
            params.push(`path=${encodeURIComponent(pathStr)}`);
        }

        params.push(`childArray=${encodeURIComponent(query.childArray)}`);
        for (const target of query.targetIds)
            params.push(`targetId=${encodeURIComponent(target)}`);

        if (options.hashAlgorithm !== undefined)
            params.push(`hashAlgorithm=${encodeURIComponent(options.hashAlgorithm)}`);

        const reqPath = `/absenceProof?${params.join('&')}`;
        const errors: string[] = [];

        for (const source of this.anchor.urls) {

            try {

                const proof   = await this.get(source, reqPath, options.signal);
                const absence = verifyAbsenceProof(this.anchor, proof, query, { at });

                return {
                    absence,
                    checkedAt: new Date(typeof at === 'string' ? Date.parse(at) : at).toISOString(),
                    source,
                    documents: { absenceProof: proof },
                };

            }
            catch (e) {
                errors.push(`${source}: ${e instanceof Error ? e.message : String(e)}`);
            }

        }

        throw new POIError(`No server of the roaming network '${this.anchor.id}' gave a verifying absence proof: ${errors.join('; ')}`);

    }


    /**
     * Downloads and cryptographically verifies a curator-signed trust and witness discovery list across `curator.urls`
     * (or explicit `options.urls`), ready for `reviewTrustList` and `applyTrustListSelection` (SPECIFICATION.md 13.4).
     */
    public static async trustList(curatorInput: TrustListCuratorAnchor | string,
                                  options: {
                                      urls?:     readonly string[];
                                      at?:       number | Date | string;
                                      previous?: TrustListChainState;
                                      fetch?:    Fetch;
                                      signal?:   AbortSignal;
                                  } = {}): Promise<CheckedTrustList> {

        const curator = typeof curatorInput === 'string' ? TrustListCuratorAnchor.parse(curatorInput) : curatorInput;
        const global  = (globalThis as { fetch?: Fetch }).fetch;
        const fetchFn = options.fetch ?? global;

        if (fetchFn === undefined)
            throw new POIError('No fetch is given, and this platform has none!');

        const urls = options.urls ?? curator.urls;
        if (urls.length === 0)
            throw new POIError(`Curator '${curator.issuerId}' specifies no discovery URLs!`);

        const at     = options.at ?? Date.now();
        const errors: string[] = [];

        for (const source of urls) {

            try {

                const response = await fetchFn(source, {
                    headers: { Accept: 'application/json' },
                    ...(options.signal !== undefined ? { signal: options.signal } : {}),
                });

                if (!response.ok)
                    throw new POIError(`HTTP ${response.status}`);

                const raw      = parseJSON(await response.text());
                const verified = verifyTrustList(raw, curator, {
                    at,
                    ...(options.previous !== undefined ? { previous: options.previous } : {}),
                });

                return {
                    verified,
                    checkedAt: new Date(typeof at === 'string' ? Date.parse(at) : at).toISOString(),
                    source,
                    documents: { trustList: raw },
                };

            }
            catch (e) {
                errors.push(`${source}: ${e instanceof Error ? e.message : String(e)}`);
            }

        }

        throw new POIError(`No discovery endpoint of curator '${curator.issuerId}' served a verifying trust list: ${errors.join('; ')}`);

    }

}
