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

import { limitedList } from '../verificationBudget.ts';
import { onlyProperties, requireArray, requireObject, requireString, requireTimestamp, timeOf, toTimestamp } from '../common.ts';
import { canonicalJSON, canonicalJSONBytes, ordinal } from '../json/canonical.ts';
import { parseJSON }                         from '../json/parse.ts';
import { clone, get, isArray, isObject, without, type JSONObject, type JSONValue } from '../json/value.ts';
import { isLowerHex, toHex }                 from '../encoding/text.ts';
import { hash }                              from '../crypto/hash.ts';
import { verifySignature }                   from '../crypto/signature.ts';
import { KeyUsages, POIPublicKey }           from '../keys.ts';
import { TrustAnchor }                       from '../proofs/trustAnchor.ts';
import { POIError }                          from '../errors.ts';
import type { TrustedWitness }               from './checkpoints.ts';
import { parseWitnessPublicationPolicy, publicPublicationURL, WITNESS_PUBLICATION_POLICY_CONTEXT, type WitnessPublicationPolicy } from './pricePublication.ts';
import { trustPolicyId }                     from './trustTransitions.ts';


export const TRUST_LIST_CURATOR_ANCHOR_CONTEXT = 'https://open.charging.cloud/contexts/wwcp/trustListCuratorAnchor/v1';
export const TRUST_LIST_CONTEXT                = 'https://open.charging.cloud/contexts/wwcp/trustList/v1';

export const MAX_TRUST_LIST_SIZE               = 2 * 1024 * 1024;
export const MAX_TRUST_LIST_SEQUENCE           = Number.MAX_SAFE_INTEGER;


function isValidPublicationId(text: string | undefined, maxLength: number): text is string {
    if (text === undefined || text.length === 0 || text.length > maxLength || text.trim() !== text)
        return false;
    for (let i = 0; i < text.length; i++)
        if (text.charCodeAt(i) < 32)
            return false;
    return true;
}

function readLocalizedObject(value: JSONValue | undefined): JSONObject | undefined {
    if (value === undefined)
        return undefined;
    if (!isObject(value))
        throw new POIError('Invalid localized name!');
    const entries = Object.entries(value);
    if (entries.length === 0)
        throw new POIError('Invalid localized name!');
    for (const [ lang, text ] of entries) {
        if (lang.trim() === '' || lang.trim() !== lang || typeof text !== 'string' || text.trim() === '')
            throw new POIError('Invalid localized name!');
    }
    return clone(value);
}

function normalizePublicURL(text: string | undefined, errorMessage: string): string {
    if (text === undefined)
        throw new POIError(errorMessage);
    if (text.length === 0 || text.trim() !== text)
        throw new POIError(errorMessage);
    try {
        return publicPublicationURL(text);
    }
    catch {
        throw new POIError(errorMessage);
    }
}

function holderGroupKey(key: POIPublicKey): string {
    return key.holder !== undefined && key.holder.length > 0 ? `h:${key.holder}` : '__unnamed__';
}

function parseEmbeddedKeyArray(value: JSONValue | undefined, maxCount: number): POIPublicKey[] {
    const arr = requireArray(value, 'Public keys');
    if (arr.length < 1 || arr.length > maxCount)
        throw new POIError(`Expected 1 to ${maxCount} public keys!`);

    const keys: POIPublicKey[] = [];
    let prevId: string | undefined;

    for (const item of arr) {
        const keyObj = requireObject(item, 'A public key in a trust list');
        if (get(keyObj, '@context') !== undefined)
            throw new POIError("Embedded keys in a trust list must not carry '@context'!");

        const parsed = POIPublicKey.parse(keyObj);
        const canonicalExpected = without(parsed.json, '@context');

        if (canonicalJSON(keyObj) !== canonicalJSON(canonicalExpected))
            throw new POIError('A key in a trust list is not in canonical POI written form!');

        if (prevId !== undefined && ordinal(prevId, parsed.id) >= 0)
            throw new POIError('Keys in a trust list must be strictly ordered by @id!');

        prevId = parsed.id;
        keys.push(parsed);
    }

    return keys;
}


/**
 * Locally pinned trust anchor of a discovery-list curator (SPECIFICATION.md section 13.4, `trustListCuratorAnchor/v1`).
 */
export class TrustListCuratorAnchor {

    private cachedFingerprint: string | undefined;

    private constructor(
        public readonly issuerId:      string,
        public readonly holders:       readonly (readonly string[])[],
        public readonly minConsensus:  number,
        public readonly urls:          readonly string[],
        public readonly name:          JSONObject | undefined
    ) {}

    public static create(issuerId:      string,
                         holders:       readonly (string | readonly string[])[],
                         minConsensus = 1,
                         urls:          readonly string[] = [],
                         name?:         JSONObject): TrustListCuratorAnchor {

        if (!isValidPublicationId(issuerId, 512))
            throw new POIError('Invalid curator issuerId!');

        if (holders.length < 1 || holders.length > 32)
            throw new POIError('Invalid curator holders!');

        const seenKeys    = new Set<string>();
        const normHolders: string[][] = [];

        for (const entry of holders) {
            const group = typeof entry === 'string' ? [ entry ] : [ ...entry ];
            if (group.length < 1 || group.length > 8)
                throw new POIError('Invalid curator holders!');

            for (const keyId of group) {
                if (!isLowerHex(keyId, 32) || seenKeys.has(keyId))
                    throw new POIError('Invalid curator holders!');
                seenKeys.add(keyId);
            }

            normHolders.push(group);
        }

        if (!Number.isInteger(minConsensus) || minConsensus < 1 || minConsensus > normHolders.length)
            throw new POIError('Invalid curator minConsensus!');

        if (urls.length > 8)
            throw new POIError('Invalid curator URLs!');

        const normUrls = urls.map(u => normalizePublicURL(u, 'Invalid curator URLs!'));
        if (new Set(normUrls).size !== normUrls.length)
            throw new POIError('Invalid curator URLs!');

        const checkedName = name === undefined ? undefined : readLocalizedObject(name);

        return new TrustListCuratorAnchor(issuerId, normHolders, minConsensus, normUrls, checkedName);

    }

    public static parse(value: JSONValue | string): TrustListCuratorAnchor {

        const parsedValue: JSONValue = typeof value === 'string' ? parseJSON(value) : value;
        const json = requireObject(parsedValue, 'A curator anchor');

        onlyProperties(json, [ '@context', 'issuerId', 'urls', 'holders', 'minConsensus', 'name' ], 'A curator anchor');

        const ctx = get(json, '@context');
        if (ctx !== undefined && ctx !== TRUST_LIST_CURATOR_ANCHOR_CONTEXT)
            throw new POIError(`The JSON-LD context of a curator anchor must be '${TRUST_LIST_CURATOR_ANCHOR_CONTEXT}'!`);

        const rawIssuer = get(json, 'issuerId');
        if (typeof rawIssuer !== 'string' || !isValidPublicationId(rawIssuer, 512))
            throw new POIError('Invalid curator issuerId!');

        let urls: string[] = [];
        const rawUrls = get(json, 'urls');
        if (rawUrls !== undefined) {
            if (!isArray(rawUrls) || rawUrls.length < 1 || rawUrls.length > 8 || rawUrls.some(u => typeof u !== 'string'))
                throw new POIError('Invalid curator URLs!');
            urls = (rawUrls as string[]).map(u => normalizePublicURL(u, 'Invalid curator URLs!'));
            if (new Set(urls).size !== urls.length)
                throw new POIError('Invalid curator URLs!');
        }

        const rawHolders = get(json, 'holders');
        if (!isArray(rawHolders) || rawHolders.length < 1 || rawHolders.length > 32)
            throw new POIError('Invalid curator holders!');

        const holders: string[][] = rawHolders.map(item => {
            if (typeof item === 'string')
                return [ item ];
            if (isArray(item) && item.length >= 1 && item.length <= 8 && item.every((x): x is string => typeof x === 'string'))
                return [ ...item ];
            throw new POIError('Invalid curator holders!');
        });

        const rawMc = get(json, 'minConsensus');
        let minConsensus = 1;
        if (rawMc !== undefined) {
            if (typeof rawMc !== 'number' || !Number.isInteger(rawMc) || rawMc < 1 || rawMc > holders.length)
                throw new POIError('Invalid curator minConsensus!');
            minConsensus = rawMc;
        }

        const name = readLocalizedObject(get(json, 'name'));

        return TrustListCuratorAnchor.create(rawIssuer, holders, minConsensus, urls, name);

    }

    /** Canonical SHA-256 fingerprint of `{holders, issuerId, minConsensus, urls}` (SPECIFICATION.md section 13.4). */
    public get fingerprint(): string {
        this.cachedFingerprint ??= toHex(hash('sha256', canonicalJSONBytes({
            holders:      this.holders.map(h => [ ...h ]),
            issuerId:     this.issuerId,
            minConsensus: this.minConsensus,
            urls:         this.urls.map(u => new URL(u).href.replace(/\/+$/u, '')).sort(ordinal),
        })));
        return this.cachedFingerprint;
    }

    public toJSON(includeContext = true): JSONObject {
        return {
            ...(includeContext ? { '@context': TRUST_LIST_CURATOR_ANCHOR_CONTEXT } : {}),
            issuerId: this.issuerId,
            ...(this.urls.length > 0 ? { urls: [ ...this.urls ] } : {}),
            holders:  this.holders.map(h => [ ...h ]),
            ...(this.minConsensus > 1 ? { minConsensus: this.minConsensus } : {}),
            ...(this.name !== undefined ? { name: clone(this.name) } : {}),
        };
    }

}


export interface TrustListIssuer {
    readonly id:            string;
    readonly name:          JSONObject | undefined;
    readonly url:           string | undefined;
    readonly minConsensus:  number;
    readonly identityKeys:  readonly POIPublicKey[];
}

export interface TrustListNetworkEntry {
    readonly trustAnchor:    TrustAnchor;
    readonly operatorId:     string | undefined;
    readonly jurisdictions:  readonly string[];
    readonly policyId:       string;
    readonly json:           JSONObject;
}

export interface TrustListWitnessEntry {
    readonly id:                string;
    readonly organization:      string;
    readonly name:              JSONObject | undefined;
    readonly networks:          readonly string[];
    readonly checkpointKeys:    readonly POIPublicKey[];
    readonly publicationKeys:   readonly POIPublicKey[];
    readonly clockErrorMs:      number | undefined;
    readonly notBefore:         number;
    readonly notAfter:          number;
    readonly journalURL:        string | undefined;
    readonly receiptEndpoints:  readonly string[];
    readonly fingerprint:       string;
    readonly allKeyIds:         readonly string[];
    readonly json:              JSONObject;
}

export interface TrustListSignature {
    readonly algorithm:  string;
    readonly keyId:      string;
    readonly value:      string;
}

export interface TrustListChainState {
    readonly issuerId:  string;
    readonly sequence:  number;
    readonly digest:    string;
    readonly signedAt:  number | Date | string;
}


/**
 * A curator-signed roaming-network trust-anchor and witness discovery list (SPECIFICATION.md section 13.4, `trustList/v1`).
 */
export class TrustList {

    private cachedDigest: string | undefined;

    private constructor(
        public readonly json:        JSONObject,
        public readonly issuer:      TrustListIssuer,
        public readonly sequence:    number,
        public readonly previous:    string | undefined,
        public readonly signedAt:    number,
        public readonly validUntil:  number,
        public readonly networks:    readonly TrustListNetworkEntry[],
        public readonly witnesses:   readonly TrustListWitnessEntry[],
        public readonly signatures:  readonly TrustListSignature[]
    ) {}

    public static parse(value: JSONValue | string): TrustList {
        return TrustList.parseInternal(value, false);
    }

    private static parseInternal(value: JSONValue | string, sizeChecked: boolean): TrustList {

        if (typeof value === 'string') {
            if (new TextEncoder().encode(value).length > MAX_TRUST_LIST_SIZE)
                throw new POIError('Trust list exceeds maximum size!');
            return TrustList.parseInternal(parseJSON(value), true);
        }

        const json = requireObject(value, 'A trust list');

        if (!sizeChecked && canonicalJSONBytes(json).length > MAX_TRUST_LIST_SIZE)
            throw new POIError('Trust list exceeds maximum size!');

        onlyProperties(json, [ '@context', 'issuer', 'sequence', 'previous', 'signedAt', 'validUntil', 'networks', 'witnesses', 'signatures' ], 'A trust list');

        if (get(json, '@context') !== TRUST_LIST_CONTEXT)
            throw new POIError(`The JSON-LD context of a trust list must be '${TRUST_LIST_CONTEXT}'!`);

        // 1. Issuer
        const issuerObj = requireObject(get(json, 'issuer'), 'A trust list issuer');
        onlyProperties(issuerObj, [ 'id', 'name', 'url', 'minConsensus', 'identityKeys' ], 'A trust list issuer');

        const rawIssuerId = get(issuerObj, 'id');
        if (typeof rawIssuerId !== 'string' || !isValidPublicationId(rawIssuerId, 512))
            throw new POIError('Invalid trust list issuer id!');

        const issuerName = readLocalizedObject(get(issuerObj, 'name'));
        const rawUrl     = get(issuerObj, 'url');
        const issuerUrl  = rawUrl === undefined
                               ? undefined
                               : typeof rawUrl === 'string'
                                     ? normalizePublicURL(rawUrl, 'Public HTTPS URL required!')
                                     : ((): never => { throw new POIError('Public HTTPS URL required!'); })();

        const identityKeys = parseEmbeddedKeyArray(get(issuerObj, 'identityKeys'), 32);
        if (identityKeys.some(k => k.usages.length > 0))
            throw new POIError('Curator identity keys must not declare usages!');

        const issuerHolderCount = new Set(identityKeys.map(holderGroupKey)).size;
        const rawIssuerMc       = get(issuerObj, 'minConsensus');
        let issuerMinConsensus  = 1;
        if (rawIssuerMc !== undefined) {
            if (typeof rawIssuerMc !== 'number' || !Number.isInteger(rawIssuerMc) || rawIssuerMc < 1 || rawIssuerMc > 32 || rawIssuerMc > issuerHolderCount)
                throw new POIError('Invalid curator minConsensus!');
            issuerMinConsensus = rawIssuerMc;
        }

        const issuer: TrustListIssuer = {
            id:           rawIssuerId,
            name:         issuerName,
            url:          issuerUrl,
            minConsensus: issuerMinConsensus,
            identityKeys,
        };

        // 2. Sequence & previous
        const rawSeq = get(json, 'sequence');
        if (typeof rawSeq !== 'number' || !Number.isInteger(rawSeq) || rawSeq < 0 || rawSeq > MAX_TRUST_LIST_SEQUENCE)
            throw new POIError('Invalid trust list sequence!');

        const rawPrev = get(json, 'previous');
        let previous: string | undefined;
        if (rawPrev !== undefined) {
            if (typeof rawPrev !== 'string' || !isLowerHex(rawPrev, 32))
                throw new POIError('Invalid trust list previous digest!');
            previous = rawPrev;
        }

        if ((rawSeq === 0) !== (previous === undefined))
            throw new POIError('Invalid trust list previous digest!');

        // 3. Timestamps
        const signedAt   = requireTimestamp(json, 'signedAt',   'The signedAt of a trust list');
        const validUntil = requireTimestamp(json, 'validUntil', 'The validUntil of a trust list');

        if (validUntil <= signedAt)
            throw new POIError('Trust list validUntil must be strictly after signedAt!');

        // 4. Networks & witnesses
        const rawNetworks  = get(json, 'networks');
        const rawWitnesses = get(json, 'witnesses');

        if (rawNetworks === undefined && rawWitnesses === undefined)
            throw new POIError('A trust list must contain at least one network or witness entry!');

        const networks: TrustListNetworkEntry[] = [];
        const rnoIdentityKeyIds = new Set<string>();

        if (rawNetworks !== undefined) {
            if (!isArray(rawNetworks) || rawNetworks.length < 1 || rawNetworks.length > 256)
                throw new POIError('Trust list networks must hold 1 to 256 entries!');

            let prevNetId: string | undefined;

            for (const item of rawNetworks) {
                const entryObj = requireObject(item, 'A trust list network entry');
                onlyProperties(entryObj, [ 'trustAnchor', 'operatorId', 'jurisdictions' ], 'A trust list network entry');

                const anchorObj = requireObject(get(entryObj, 'trustAnchor'), 'An embedded trustAnchor');
                if (get(anchorObj, '@context') !== undefined)
                    throw new POIError("An embedded trust anchor must not carry '@context'!");

                const parsedAnchor    = TrustAnchor.fromJSON(anchorObj);
                for (const u of parsedAnchor.urls)
                    normalizePublicURL(u, 'Public HTTPS URL required!');
                const canonicalAnchor = without(parsedAnchor.toJSON(), '@context');

                if (canonicalJSON(anchorObj) !== canonicalJSON(canonicalAnchor))
                    throw new POIError('Embedded trust anchor is not in canonical written form!');

                if (prevNetId !== undefined && ordinal(prevNetId, parsedAnchor.id) >= 0)
                    throw new POIError('Trust list networks must be strictly ordered by @id without duplicates!');

                prevNetId = parsedAnchor.id;

                for (const holderGroup of parsedAnchor.holders)
                    for (const kid of holderGroup)
                        rnoIdentityKeyIds.add(kid);

                const rawOpId = get(entryObj, 'operatorId');
                let operatorId: string | undefined;
                if (rawOpId !== undefined) {
                    if (typeof rawOpId !== 'string' || !isValidPublicationId(rawOpId, 128))
                        throw new POIError('Invalid network operatorId!');
                    operatorId = rawOpId;
                }

                const jurisdictions: string[] = [];
                const rawJur = get(entryObj, 'jurisdictions');
                if (rawJur !== undefined) {
                    if (!isArray(rawJur) || rawJur.length < 1 || rawJur.length > 64)
                        throw new POIError('Jurisdictions must be strictly ordered 3-letter uppercase ISO codes!');

                    let prevJur: string | undefined;
                    for (const jt of rawJur) {
                        if (typeof jt !== 'string' || !/^[A-Z]{3}$/u.test(jt) || (prevJur !== undefined && ordinal(prevJur, jt) >= 0))
                            throw new POIError('Jurisdictions must be strictly ordered 3-letter uppercase ISO codes!');
                        prevJur = jt;
                        jurisdictions.push(jt);
                    }
                }

                networks.push({
                    trustAnchor: parsedAnchor,
                    operatorId,
                    jurisdictions,
                    policyId: trustPolicyId(parsedAnchor),
                    json:     clone(entryObj),
                });
            }
        }

        const witnesses: TrustListWitnessEntry[] = [];
        const witnessKeyOrg = new Map<string, string>();

        if (rawWitnesses !== undefined) {
            if (!isArray(rawWitnesses) || rawWitnesses.length < 1 || rawWitnesses.length > 256)
                throw new POIError('Trust list witnesses must hold 1 to 256 entries!');

            let prevWitId: string | undefined;

            for (const item of rawWitnesses) {
                const witObj = requireObject(item, 'A trust list witness entry');
                onlyProperties(witObj, [
                    'id', 'organization', 'name', 'networks', 'checkpointKeys', 'publicationKeys',
                    'clockErrorMs', 'notBefore', 'notAfter', 'journalURL', 'receiptEndpoints',
                ], 'A trust list witness entry');

                const rawId  = get(witObj, 'id');
                const rawOrg = get(witObj, 'organization');

                if (typeof rawId !== 'string' || typeof rawOrg !== 'string' ||
                    !isValidPublicationId(rawId, 512) || !isValidPublicationId(rawOrg, 512))
                    throw new POIError('Invalid witness identifier or organization!');

                if (prevWitId !== undefined && ordinal(prevWitId, rawId) >= 0)
                    throw new POIError('Trust list witnesses must be strictly ordered by id without duplicates!');

                prevWitId = rawId;

                const witName = readLocalizedObject(get(witObj, 'name'));

                const rawScopes = get(witObj, 'networks');
                if (!isArray(rawScopes) || rawScopes.length < 1 || rawScopes.length > 64)
                    throw new POIError('Witness networks must be strictly ordered explicit network identifications!');

                const scopes: string[] = [];
                let prevScope: string | undefined;
                for (const st of rawScopes) {
                    if (typeof st !== 'string' || st === '*' || !isValidPublicationId(st, 128) ||
                        (prevScope !== undefined && ordinal(prevScope, st) >= 0))
                        throw new POIError('Witness networks must be strictly ordered explicit network identifications!');
                    prevScope = st;
                    scopes.push(st);
                }

                const rawCpKeys  = get(witObj, 'checkpointKeys');
                const rawPubKeys = get(witObj, 'publicationKeys');

                const cpKeys  = rawCpKeys  === undefined ? [] : parseEmbeddedKeyArray(rawCpKeys,  8);
                const pubKeys = rawPubKeys === undefined ? [] : parseEmbeddedKeyArray(rawPubKeys, 8);

                if (cpKeys.some(k => !k.maySign(KeyUsages.Party)))
                    throw new POIError("Checkpoint witness key usage must allow 'party'!");

                if (pubKeys.some(k => !k.maySign(KeyUsages.WitnessPublications)))
                    throw new POIError("Publication witness key usage must allow 'witnessPublications'!");

                if (cpKeys.length === 0 && pubKeys.length === 0)
                    throw new POIError('A witness entry must declare checkpointKeys or publicationKeys!');

                for (const k of [ ...cpKeys, ...pubKeys ]) {
                    if (rnoIdentityKeyIds.has(k.id))
                        throw new POIError('Witness key thumbprint conflicts with a roaming network operator identity key!');

                    const existingOrg = witnessKeyOrg.get(k.id);
                    if (existingOrg !== undefined && existingOrg !== rawOrg)
                        throw new POIError('The same witness key cannot represent different organizations!');

                    witnessKeyOrg.set(k.id, rawOrg);
                }

                const rawCe = get(witObj, 'clockErrorMs');
                let clockErrorMs: number | undefined;
                if (rawCe !== undefined) {
                    if (typeof rawCe !== 'number' || !Number.isInteger(rawCe) || rawCe < 0 || rawCe > 300_000)
                        throw new POIError('Witness clockErrorMs must be an integer from 0 to 300000!');
                    clockErrorMs = rawCe;
                }
                else if (pubKeys.length > 0) {
                    throw new POIError('Witness clockErrorMs is required when publicationKeys are declared!');
                }

                const notBefore = requireTimestamp(witObj, 'notBefore', 'The notBefore of a witness entry');
                const notAfter  = requireTimestamp(witObj, 'notAfter',  'The notAfter of a witness entry');
                if (notAfter <= notBefore)
                    throw new POIError('Witness notAfter must be strictly after notBefore!');

                const rawJournal = get(witObj, 'journalURL');
                const journalURL = rawJournal === undefined
                                       ? undefined
                                       : typeof rawJournal === 'string'
                                             ? normalizePublicURL(rawJournal, 'Public HTTPS URL required!')
                                             : ((): never => { throw new POIError('Public HTTPS URL required!'); })();

                const receiptEndpoints: string[] = [];
                const rawEps = get(witObj, 'receiptEndpoints');
                if (rawEps !== undefined) {
                    if (!isArray(rawEps) || rawEps.length < 1 || rawEps.length > 4)
                        throw new POIError('Witness receiptEndpoints must hold 1 to 4 distinct public HTTPS URLs!');

                    const seenEps = new Set<string>();
                    for (const ep of rawEps) {
                        if (typeof ep !== 'string')
                            throw new POIError('Witness receiptEndpoints must hold 1 to 4 distinct public HTTPS URLs!');
                        const normEp = normalizePublicURL(ep, 'Witness receiptEndpoints must hold 1 to 4 distinct public HTTPS URLs!');
                        if (seenEps.has(normEp))
                            throw new POIError('Witness receiptEndpoints must hold 1 to 4 distinct public HTTPS URLs!');
                        seenEps.add(normEp);
                        receiptEndpoints.push(normEp);
                    }
                }

                const clonedWit = clone(witObj);
                const allKeyIds = [ ...new Set([ ...cpKeys.map(k => k.id), ...pubKeys.map(k => k.id) ]) ].sort(ordinal);

                witnesses.push({
                    id:               rawId,
                    organization:     rawOrg,
                    name:             witName,
                    networks:         scopes,
                    checkpointKeys:   cpKeys,
                    publicationKeys:  pubKeys,
                    clockErrorMs,
                    notBefore,
                    notAfter,
                    journalURL,
                    receiptEndpoints,
                    fingerprint:      toHex(hash('sha256', canonicalJSONBytes(clonedWit))),
                    allKeyIds,
                    json:             clonedWit,
                });
            }
        }

        // 5. Signatures
        const rawSigs = limitedList('maxSignatures', requireArray(get(json, 'signatures'), 'The signatures of a trust list'));
        if (rawSigs.length < 1 || rawSigs.length > 32)
            throw new POIError('A trust list requires 1 to 32 signatures!');

        const signatures: TrustListSignature[] = [];
        const seenSigKeys = new Set<string>();

        for (const item of rawSigs) {
            const sigObj = requireObject(item, 'A signature of a trust list');
            onlyProperties(sigObj, [ 'algorithm', 'keyId', 'value' ], 'A signature of a trust list');

            const algorithm = requireString(sigObj, 'algorithm', 'The algorithm of a trust list signature');
            const keyId     = requireString(sigObj, 'keyId',     'The keyId of a trust list signature');
            const sigValue  = requireString(sigObj, 'value',     'The value of a trust list signature');

            if (!isValidPublicationId(algorithm, 64) || !isLowerHex(keyId, 32) || sigValue.length === 0)
                throw new POIError('Invalid signature fields on trust list!');

            if (seenSigKeys.has(keyId))
                throw new POIError('Duplicate signature keyId on trust list!');

            seenSigKeys.add(keyId);
            signatures.push({ algorithm, keyId, value: sigValue });
        }

        return new TrustList(clone(json), issuer, rawSeq, previous, signedAt, validUntil, networks, witnesses, signatures);

    }

    public content(): JSONObject {
        return without(this.json, 'signatures');
    }

    public signingBytes(algorithm: string, keyId: string): Uint8Array {
        return canonicalJSONBytes({ ...this.content(), algorithm, keyId });
    }

    /** SHA-256 of the canonical JSON of `content()` (with `@context`, without `signatures`), as 64 lowercase hex digits. */
    public digestHex(): string {
        this.cachedDigest ??= toHex(hash('sha256', canonicalJSONBytes(this.content())));
        return this.cachedDigest;
    }

    public get chainState(): TrustListChainState {
        return {
            issuerId: this.issuer.id,
            sequence: this.sequence,
            digest:   this.digestHex(),
            signedAt: toTimestamp(this.signedAt),
        };
    }

}


export interface VerifiedTrustList {
    readonly list:                   TrustList;
    readonly curator:                TrustListCuratorAnchor;
    readonly listDigest:             string;
    readonly curatorFingerprint:     string;
    readonly requiredConsensus:      number;
    readonly signedByHolderIndices:  readonly number[];
}

export interface VerifyTrustListOptions {
    /** The time the list is verified at, which its `signedAt` ... `validUntil` must enclose (13.4): now, or the time of the evidence checked. */
    readonly at:         number | Date | string;
    /** The state of the list of the same curator accepted before, which an application holding one must give (13.4). */
    readonly previous?:  TrustListChainState;
}


/**
 * Verifies a curator-signed `TrustList` against a locally pinned `TrustListCuratorAnchor` and optional previous chain
 * state (SPECIFICATION.md section 13.4). Grants no trust to networks or witnesses until reviewed and explicitly selected.
 */
export function verifyTrustList(listInput:  JSONValue | string | TrustList,
                                curator:    TrustListCuratorAnchor,
                                options:    VerifyTrustListOptions): VerifiedTrustList {

    const list = listInput instanceof TrustList ? listInput : TrustList.parse(listInput);

    if (list.issuer.id !== curator.issuerId)
        throw new POIError(`Trust list issuer '${list.issuer.id}' does not match pinned curator '${curator.issuerId}'!`);

    const trustedHolderOfKey = new Map<string, number>();
    curator.holders.forEach((group, idx) => {
        for (const keyId of group)
            trustedHolderOfKey.set(keyId, idx);
    });

    const nameOfPinnedHolder = new Map<number, string>();
    const pinnedHolderOfName = new Map<string, number>();

    for (const key of list.issuer.identityKeys) {
        const holderIdx = trustedHolderOfKey.get(key.id);
        if (holderIdx === undefined)
            continue;

        const declaredName = holderGroupKey(key);
        const prevName     = nameOfPinnedHolder.get(holderIdx);
        const prevIdx      = pinnedHolderOfName.get(declaredName);

        if ((prevName !== undefined && prevName !== declaredName) ||
            (prevIdx !== undefined && prevIdx !== holderIdx))
            throw new POIError('Trust list re-groups pinned curator holders inconsistently!');

        nameOfPinnedHolder.set(holderIdx, declaredName);
        pinnedHolderOfName.set(declaredName, holderIdx);
    }

    const keysById            = new Map(list.issuer.identityKeys.map(k => [ k.id, k ]));
    const signedHolderIndices = new Set<number>();

    for (const sig of list.signatures) {
        const key = keysById.get(sig.keyId);
        if (key === undefined)
            continue;

        if (!key.isValidAt(list.signedAt))
            throw new POIError(`Curator identity key '${key.id}' was not valid at signedAt!`);

        try {
            verifySignature(sig.algorithm, key.key, list.signingBytes(sig.algorithm, sig.keyId), sig.value);
        }
        catch {
            throw new POIError('Invalid signature on trust list!');
        }

        const trustedIdx = trustedHolderOfKey.get(key.id);
        if (trustedIdx !== undefined)
            signedHolderIndices.add(trustedIdx);
    }

    const requiredConsensus = Math.max(curator.minConsensus, list.issuer.minConsensus);
    if (signedHolderIndices.size < requiredConsensus)
        throw new POIError(`Trust list is signed by ${signedHolderIndices.size} trusted curator holder(s), requiring ${requiredConsensus}!`);

    const atMs = timeOf(options.at);
    if (!(list.signedAt <= atMs && atMs <= list.validUntil))
        throw new POIError('Trust list is not valid at the evaluation timestamp!');

    if (options.previous !== undefined) {
        if (options.previous.issuerId !== list.issuer.id)
            throw new POIError('Previous trust list state belongs to a different curator!');

        if (list.sequence !== options.previous.sequence + 1 || list.previous !== options.previous.digest)
            throw new POIError('Trust list does not follow the previous sequence and digest!');

        if (list.signedAt < timeOf(options.previous.signedAt))
            throw new POIError('Trust list signedAt precedes the previous trust list!');
    }

    return {
        list,
        curator,
        listDigest:            list.digestHex(),
        curatorFingerprint:    curator.fingerprint,
        requiredConsensus,
        signedByHolderIndices: [ ...signedHolderIndices ].sort((a, b) => a - b),
    };

}


export type TrustListNetworkDiffStatus = 'new' | 'unchanged' | 'updated' | 'quorum-downgrade-warning';
export type TrustListWitnessDiffStatus = 'new' | 'unchanged' | 'updated' | 'organization-conflict-warning';

export interface LocalWitnessTrustState {
    readonly id:            string;
    readonly organization?: string;
    readonly keyIds:        readonly string[];
    readonly fingerprint?:  string;
}

export interface TrustListNetworkReview {
    readonly roamingNetworkId:  string;
    readonly policyId:          string;
    readonly diffStatus:        TrustListNetworkDiffStatus;
    readonly minConsensus:      number;
    readonly holderCount:       number;
    readonly urls:              readonly string[];
    readonly operatorId:        string | undefined;
    readonly jurisdictions:     readonly string[];
    readonly entry:             TrustListNetworkEntry;
}

export interface TrustListWitnessReview {
    readonly witnessId:           string;
    readonly organization:        string;
    readonly witnessFingerprint:  string;
    readonly diffStatus:          TrustListWitnessDiffStatus;
    readonly networks:            readonly string[];
    readonly checkpointKeyIds:    readonly string[];
    readonly publicationKeyIds:   readonly string[];
    readonly clockErrorMs:        number | undefined;
    readonly notBefore:           string;
    readonly notAfter:            string;
    readonly entry:               TrustListWitnessEntry;
}

export interface TrustListReview {
    readonly verified:            VerifiedTrustList;
    readonly listDigest:          string;
    readonly curatorFingerprint:  string;
    readonly networks:            readonly TrustListNetworkReview[];
    readonly witnesses:           readonly TrustListWitnessReview[];
}


/**
 * Builds a review-before-trust import proposal for a `VerifiedTrustList` against existing local trust
 * (SPECIFICATION.md section 13.4). Grants no trust until `applyTrustListSelection` is called with explicit IDs.
 */
export function reviewTrustList(verified: VerifiedTrustList,
                                local: {
                                    localAnchors?:   readonly TrustAnchor[];
                                    localWitnesses?: readonly LocalWitnessTrustState[];
                                } = {}): TrustListReview {

    const localAnchorMap = new Map<string, TrustAnchor>();
    for (const anchor of local.localAnchors ?? [])
        localAnchorMap.set(anchor.id, anchor);

    const localWitnesses = local.localWitnesses ?? [];

    const networks: TrustListNetworkReview[] = verified.list.networks.map(entry => {
        const rnId     = entry.trustAnchor.id;
        const policyId = entry.policyId;
        const existing = localAnchorMap.get(rnId);

        let diffStatus: TrustListNetworkDiffStatus;
        if (existing === undefined) {
            diffStatus = 'new';
        }
        else if (trustPolicyId(existing) === policyId) {
            diffStatus = 'unchanged';
        }
        else {
            const existingKeys  = new Set(existing.holders.flat());
            const candidateKeys = entry.trustAnchor.holders.flat();
            const hasOverlap    = candidateKeys.some(k => existingKeys.has(k));

            diffStatus = entry.trustAnchor.minConsensus < existing.minConsensus || !hasOverlap
                             ? 'quorum-downgrade-warning'
                             : 'updated';
        }

        return {
            roamingNetworkId: rnId,
            policyId,
            diffStatus,
            minConsensus:     entry.trustAnchor.minConsensus,
            holderCount:      entry.trustAnchor.holders.length,
            urls:             entry.trustAnchor.urls,
            operatorId:       entry.operatorId,
            jurisdictions:    entry.jurisdictions,
            entry,
        };
    });

    const witnesses: TrustListWitnessReview[] = verified.list.witnesses.map(entry => {
        const keySet = new Set(entry.allKeyIds);
        const sameId = localWitnesses.find(w => w.id === entry.id);

        const orgConflict =
            (sameId?.organization !== undefined && sameId.organization !== entry.organization) ||
            localWitnesses.some(w => w.organization !== undefined &&
                                     w.organization !== entry.organization &&
                                     w.keyIds.some(k => keySet.has(k)));

        let diffStatus: TrustListWitnessDiffStatus;
        if (orgConflict) {
            diffStatus = 'organization-conflict-warning';
        }
        else if (sameId === undefined) {
            diffStatus = 'new';
        }
        else {
            const normLocalKeys = [ ...new Set(sameId.keyIds) ].sort(ordinal);
            const sameKeys      = normLocalKeys.length === entry.allKeyIds.length &&
                                  normLocalKeys.every((k, idx) => k === entry.allKeyIds[idx]);
            const unchanged     = sameId.fingerprint !== undefined
                                      ? sameId.fingerprint === entry.fingerprint
                                      : sameKeys;
            diffStatus = unchanged ? 'unchanged' : 'updated';
        }

        return {
            witnessId:          entry.id,
            organization:       entry.organization,
            witnessFingerprint: entry.fingerprint,
            diffStatus,
            networks:           entry.networks,
            checkpointKeyIds:   entry.checkpointKeys.map(k => k.id),
            publicationKeyIds:  entry.publicationKeys.map(k => k.id),
            clockErrorMs:       entry.clockErrorMs,
            notBefore:          toTimestamp(entry.notBefore),
            notAfter:           toTimestamp(entry.notAfter),
            entry,
        };
    });

    return {
        verified,
        listDigest:         verified.listDigest,
        curatorFingerprint: verified.curatorFingerprint,
        networks,
        witnesses,
    };

}


export interface TrustListSelectionInput {
    readonly approvedNetworkIds?:  readonly string[];
    readonly approvedWitnessIds?:  readonly string[];
    readonly allowWarnings?:       boolean;
}

export interface MaterializedTrustSelection {
    readonly trustAnchors:            ReadonlyMap<string, TrustAnchor>;
    readonly witnesses:               readonly TrustListWitnessEntry[];
    checkpointWitnessesFor(roamingNetworkId: string): TrustedWitness[];
    publicationPolicyFor(roamingNetworkId: string, requiredOrganizations?: number): WitnessPublicationPolicy;
}


/**
 * Materializes an explicit user/caller selection from a `TrustListReview` into local `TrustAnchor`s, checkpoint
 * `TrustedWitness` sets and per-network `WitnessPublicationPolicy` objects (SPECIFICATION.md section 13.4).
 * Selecting nothing imports nothing; warning entries require `allowWarnings: true`.
 */
export function applyTrustListSelection(review:    TrustListReview,
                                        selection: TrustListSelectionInput = {}): MaterializedTrustSelection {

    const allowWarnings = selection.allowWarnings === true;
    const byNetId       = new Map(review.networks.map(n => [ n.roamingNetworkId, n ]));
    const byWitId       = new Map(review.witnesses.map(w => [ w.witnessId, w ]));

    const trustAnchors = new Map<string, TrustAnchor>();
    const seenNets     = new Set<string>();

    for (const netId of selection.approvedNetworkIds ?? []) {
        const item = byNetId.get(netId);
        if (item === undefined || seenNets.has(netId))
            throw new POIError('Unknown or duplicate approved network id!');

        if (item.diffStatus === 'quorum-downgrade-warning' && !allowWarnings)
            throw new POIError('Refusing to import network with quorum-downgrade-warning without allowWarnings!');

        seenNets.add(netId);
        trustAnchors.set(netId, item.entry.trustAnchor);
    }

    const witnesses: TrustListWitnessEntry[] = [];
    const seenWits = new Set<string>();

    for (const witId of selection.approvedWitnessIds ?? []) {
        const item = byWitId.get(witId);
        if (item === undefined || seenWits.has(witId))
            throw new POIError('Unknown or duplicate approved witness id!');

        if (item.diffStatus === 'organization-conflict-warning' && !allowWarnings)
            throw new POIError('Refusing to import witness with organization-conflict-warning without allowWarnings!');

        seenWits.add(witId);
        witnesses.push(item.entry);
    }

    return {
        trustAnchors,
        witnesses,
        checkpointWitnessesFor(roamingNetworkId: string): TrustedWitness[] {
            return witnesses
                .filter(w => w.networks.includes(roamingNetworkId))
                .flatMap(w => w.checkpointKeys.map(key => ({ witness: w.id, key })));
        },
        publicationPolicyFor(roamingNetworkId: string, requiredOrganizations = 2): WitnessPublicationPolicy {
            const matching = witnesses.filter(w => w.networks.includes(roamingNetworkId) && w.publicationKeys.length > 0);
            return parseWitnessPublicationPolicy({
                '@context': WitnessPublicationPolicyContext,
                requiredOrganizations,
                witnesses: matching.map(w => ({
                    id:           w.id,
                    organization: w.organization,
                    role:         'price-publication-and-time',
                    networks:     w.networks.slice(0, 32),
                    keys:         w.publicationKeys.map(k => {
                        const kj = without(k.json, '@context');
                        return get(kj, 'usages') === undefined ? { ...kj, usages: [ KeyUsages.WitnessPublications ] } : kj;
                    }),
                    notBefore:    toTimestamp(w.notBefore),
                    notAfter:     toTimestamp(w.notAfter),
                    clockErrorMs: w.clockErrorMs ?? 0,
                    endpoints:    [ ...w.receiptEndpoints ],
                })),
            });
        },
    };

}

const WitnessPublicationPolicyContext = WITNESS_PUBLICATION_POLICY_CONTEXT;
