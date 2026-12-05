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

import { onlyProperties, optionalString, requireObject, requireString, requireTimestamp } from '../common.ts';
import { hash } from '../crypto/hash.ts';
import { verifySignature } from '../crypto/signature.ts';
import { isLowerHex, toHex } from '../encoding/text.ts';
import { POIError } from '../errors.ts';
import { canonicalJSONBytes } from '../json/canonical.ts';
import { asText, get, type JSONObject, type JSONValue } from '../json/value.ts';
import { POIPublicKey } from '../keys.ts';
import { PriceStatement } from '../proofs/priceStatement.ts';
import type { VerifiedChargingStation } from './chargingStation.ts';
import type { HistoricalMeterPolicy } from './historicalMeasurements.ts';


export const CUSTOMER_CONSENT_CONTEXT         = 'https://open.charging.cloud/contexts/wwcp/customerConsent/v1';
export const CUSTOMER_CONSENT_RECEIPT_CONTEXT = 'https://open.charging.cloud/contexts/wwcp/customerConsentReceipt/v1';

const MAX_CONSENT_WINDOW_MS = 15 * 60 * 1000;
const NONCE_HEX             = /^(?:[0-9a-f]{2}){16,64}$/u;

const CONSENT_PROPERTIES = [
    '@context', 'roamingNetworkId', 'EVSEId', 'chargingMode',
    'chargingTariffId', 'tariffSHA256',
    'priceStatementDigest', 'priceStatementSHA256',
    'chargingTariffOfferId', 'offerSHA256',
    'eMobilityProviderId', 'nonce', 'ephemeralKey',
    'consentedAt', 'notAfter', 'algorithm', 'value',
] as const;

const RECEIPT_PROPERTIES = [
    '@context', 'consent', 'role', 'signer', 'countersignedAt', 'algorithm', 'keyId', 'value',
] as const;


export interface CustomerConsentHashes {
    readonly tariffSHA256?:          string;
    readonly priceStatementDigest?:  string;
    readonly priceStatementSHA256?:  string;
    readonly offerSHA256?:           string;
}

export interface CustomerConsentPolicy {
    readonly expectedEphemeralKeyThumbprint?:  string;
    readonly expectedReceiptSHA256?:           string;
}


function consentIdentifier(json: JSONObject, property: string, message: string): string {
    const text = get(json, property);
    if (typeof text !== 'string' || text.trim() !== text || text.length === 0 || text.length > 512)
        throw new POIError(message);
    for (let i = 0; i < text.length; i++)
        if (text.charCodeAt(i) < 32)
            throw new POIError(message);
    return text;
}


/**
 * Computes the canonical SHA-256 bindings of the commercial objects a customer consents to before charging starts
 * (SPECIFICATION.md, section 14.9).
 */
export function customerConsentHashes(options: {
    readonly tariff?:          JSONObject;
    readonly priceStatement?:  PriceStatement | JSONObject;
    readonly offer?:           JSONObject;
}): CustomerConsentHashes {

    let statementDigest: string | undefined;
    let statementSHA256: string | undefined;

    if (options.priceStatement !== undefined) {
        const stmt      = options.priceStatement instanceof PriceStatement
                              ? options.priceStatement
                              : PriceStatement.parse(options.priceStatement);
        const rawJSON   = options.priceStatement instanceof PriceStatement
                              ? options.priceStatement.json
                              : options.priceStatement;
        statementDigest = stmt.digestHex();
        statementSHA256 = toHex(hash('sha256', canonicalJSONBytes(rawJSON)));
    }

    return {
        ...(options.tariff === undefined ? {} : { tariffSHA256: toHex(hash('sha256', canonicalJSONBytes(options.tariff))) }),
        ...(statementDigest === undefined || statementSHA256 === undefined ? {} : {
            priceStatementDigest: statementDigest,
            priceStatementSHA256: statementSHA256,
        }),
        ...(options.offer  === undefined ? {} : { offerSHA256:  toHex(hash('sha256', canonicalJSONBytes(options.offer))) }),
    };

}


/**
 * Parses and validates a local caller-supplied customer consent policy. Never read from untrusted evidence.
 */
export function parseCustomerConsentPolicy(value: JSONValue): CustomerConsentPolicy {

    const json = requireObject(value, 'Customer consent policy');
    onlyProperties(json, [ 'expectedEphemeralKeyThumbprint', 'expectedReceiptSHA256' ], 'Customer consent policy');

    const thumbprint  = optionalString(json, 'expectedEphemeralKeyThumbprint');
    const receiptHash = optionalString(json, 'expectedReceiptSHA256');

    if ((thumbprint  !== undefined && !isLowerHex(thumbprint,  32)) ||
        (receiptHash !== undefined && !isLowerHex(receiptHash, 32)))
        throw new POIError('Invalid customer consent evaluation context');

    return Object.freeze({
        ...(thumbprint  === undefined ? {} : { expectedEphemeralKeyThumbprint: thumbprint }),
        ...(receiptHash === undefined ? {} : { expectedReceiptSHA256:          receiptHash }),
    });

}

function isValidConsentPolicy(policy: CustomerConsentPolicy | undefined): boolean {
    if (policy === undefined)
        return true;
    return (policy.expectedEphemeralKeyThumbprint === undefined || isLowerHex(policy.expectedEphemeralKeyThumbprint, 32)) &&
           (policy.expectedReceiptSHA256          === undefined || isLowerHex(policy.expectedReceiptSHA256,          32));
}


/**
 * A privacy-preserving pre-session customer consent intent signed by a single-session ephemeral COSE keypair
 * (SPECIFICATION.md, section 14.9, `customerConsent/v1`).
 */
export class CustomerConsent {

    private constructor(
        public readonly json:          JSONObject,
        public readonly ephemeralKey:  POIPublicKey,
        public readonly consentedAt:   number,
        public readonly notAfter:      number,
    ) {}

    public get roamingNetworkId(): string                 { return requireString(this.json,  'roamingNetworkId'); }
    public get evseId(): string                           { return requireString(this.json,  'EVSEId'); }
    public get chargingMode(): 'adhoc' | 'contract'       { return requireString(this.json,  'chargingMode') as 'adhoc' | 'contract'; }
    public get chargingTariffId(): string | undefined     { return optionalString(this.json, 'chargingTariffId'); }
    public get tariffSHA256(): string | undefined         { return optionalString(this.json, 'tariffSHA256'); }
    public get priceStatementDigest(): string | undefined { return optionalString(this.json, 'priceStatementDigest'); }
    public get priceStatementSHA256(): string | undefined { return optionalString(this.json, 'priceStatementSHA256'); }
    public get chargingTariffOfferId(): string | undefined { return optionalString(this.json, 'chargingTariffOfferId'); }
    public get offerSHA256(): string | undefined          { return optionalString(this.json, 'offerSHA256'); }
    public get eMobilityProviderId(): string | undefined  { return optionalString(this.json, 'eMobilityProviderId'); }
    public get nonce(): string                            { return requireString(this.json,  'nonce'); }
    public get algorithm(): string                        { return requireString(this.json,  'algorithm'); }
    public get value(): string                            { return requireString(this.json,  'value'); }

    public static parse(value: JSONValue | undefined): CustomerConsent {

        const json = requireObject(value, 'Customer consent');
        onlyProperties(json, CONSENT_PROPERTIES, 'Customer consent');

        if (get(json, '@context') !== CUSTOMER_CONSENT_CONTEXT)
            throw new POIError('Unsupported customer consent context');

        for (const field of [ 'roamingNetworkId', 'EVSEId', 'algorithm' ])
            consentIdentifier(json, field, 'Invalid customer consent identity');

        const chargingMode = get(json, 'chargingMode');
        if (chargingMode !== 'adhoc' && chargingMode !== 'contract')
            throw new POIError("Customer consent chargingMode must be 'adhoc' or 'contract'");

        if (get(json, 'eMobilityProviderId') !== undefined) {
            consentIdentifier(json, 'eMobilityProviderId', 'Invalid customer consent identity');
            if (chargingMode === 'adhoc')
                throw new POIError('Ad-hoc customer consent must not name an e-mobility provider');
        }

        const hasTariffId   = get(json, 'chargingTariffId')      !== undefined;
        const hasTariffHash = get(json, 'tariffSHA256')          !== undefined;
        const hasStmtDigest = get(json, 'priceStatementDigest')  !== undefined;
        const hasStmtHash   = get(json, 'priceStatementSHA256')  !== undefined;
        const hasOfferId    = get(json, 'chargingTariffOfferId') !== undefined;
        const hasOfferHash  = get(json, 'offerSHA256')           !== undefined;

        if (hasTariffId !== hasTariffHash ||
            hasStmtDigest !== hasStmtHash ||
            (hasStmtDigest && !hasTariffId) ||
            hasOfferId !== hasOfferHash ||
            (!hasTariffHash && !hasOfferHash))
            throw new POIError('Invalid customer consent commercial bindings');

        if (hasTariffId) {
            consentIdentifier(json, 'chargingTariffId', 'Invalid customer consent identity');
            const h = get(json, 'tariffSHA256');
            if (typeof h !== 'string' || !isLowerHex(h, 32))
                throw new POIError('Invalid customer consent commercial bindings');
        }

        if (hasStmtDigest) {
            const d = get(json, 'priceStatementDigest');
            const h = get(json, 'priceStatementSHA256');
            if (typeof d !== 'string' || !isLowerHex(d, 32) || typeof h !== 'string' || !isLowerHex(h, 32))
                throw new POIError('Invalid customer consent commercial bindings');
        }

        if (hasOfferId) {
            consentIdentifier(json, 'chargingTariffOfferId', 'Invalid customer consent identity');
            const h = get(json, 'offerSHA256');
            if (typeof h !== 'string' || !isLowerHex(h, 32))
                throw new POIError('Invalid customer consent commercial bindings');
        }

        const nonce = get(json, 'nonce');
        if (typeof nonce !== 'string' || !NONCE_HEX.test(nonce))
            throw new POIError('Customer consent nonce must be 16 to 64 bytes of lowercase hex');

        let ephemeralKey: POIPublicKey;
        try {
            const ephObj = requireObject(get(json, 'ephemeralKey'), 'An ephemeral customer consent key');
            onlyProperties(ephObj, [ '@id', 'key' ], 'An ephemeral customer consent key');
            ephemeralKey = POIPublicKey.parse(ephObj, 'An ephemeral customer consent key');
        }
        catch {
            throw new POIError('Invalid ephemeral customer consent key');
        }

        const consentedAt = requireTimestamp(json, 'consentedAt');
        const notAfter    = requireTimestamp(json, 'notAfter');

        if (notAfter <= consentedAt || notAfter - consentedAt > MAX_CONSENT_WINDOW_MS)
            throw new POIError('Customer consent validity window must be positive and at most 15 minutes');

        const sig = get(json, 'value');
        if (typeof sig !== 'string' || sig.length === 0 || sig.length > 131072)
            throw new POIError('Invalid customer consent signature size');

        return new CustomerConsent(json, ephemeralKey, consentedAt, notAfter);

    }

    public signingBytes(): Uint8Array {
        const { value: _, ...signed } = this.json;
        return canonicalJSONBytes(signed);
    }

    public verifySignature(): void {
        try {
            verifySignature(this.algorithm, this.ephemeralKey.key, this.signingBytes(), this.value);
        }
        catch {
            throw new POIError('Invalid ephemeral customer consent signature');
        }
    }

}


/**
 * A bilateral pre-session customer consent receipt countersigned before charging starts by the charging station operator
 * or e-mobility provider (SPECIFICATION.md, section 14.9, `customerConsentReceipt/v1`).
 */
export class CustomerConsentReceipt {

    private constructor(
        public readonly json:             JSONObject,
        public readonly consent:          CustomerConsent,
        public readonly countersignedAt:  number,
    ) {}

    public get role(): 'chargingStationOperator' | 'eMobilityProvider' {
        return requireString(this.json, 'role') as 'chargingStationOperator' | 'eMobilityProvider';
    }

    public get signer(): string    { return requireString(this.json, 'signer'); }
    public get algorithm(): string { return requireString(this.json, 'algorithm'); }
    public get keyId(): string     { return requireString(this.json, 'keyId'); }
    public get value(): string     { return requireString(this.json, 'value'); }

    public static parse(value: JSONValue | undefined): CustomerConsentReceipt {

        const json = requireObject(value, 'Customer consent receipt');
        onlyProperties(json, RECEIPT_PROPERTIES, 'Customer consent receipt');

        if (get(json, '@context') !== CUSTOMER_CONSENT_RECEIPT_CONTEXT)
            throw new POIError('Unsupported customer consent receipt context');

        const consent = CustomerConsent.parse(get(json, 'consent'));
        const role    = get(json, 'role');

        if (role !== 'chargingStationOperator' && role !== 'eMobilityProvider')
            throw new POIError('Unsupported customer consent receipt role');

        for (const field of [ 'signer', 'algorithm', 'keyId' ])
            consentIdentifier(json, field, 'Invalid customer consent receipt identity');

        const signer = requireString(json, 'signer');

        if (role === 'eMobilityProvider' && (consent.chargingMode !== 'contract' || consent.eMobilityProviderId !== signer))
            throw new POIError('Provider-countersigned consent receipt requires contract mode naming that provider');

        const countersignedAt = requireTimestamp(json, 'countersignedAt');

        if (countersignedAt < consent.consentedAt || countersignedAt > consent.notAfter)
            throw new POIError('Customer consent receipt must be countersigned within the consent validity window');

        const sig = get(json, 'value');
        if (typeof sig !== 'string' || sig.length === 0 || sig.length > 131072)
            throw new POIError('Invalid customer consent countersignature size');

        return new CustomerConsentReceipt(json, consent, countersignedAt);

    }

    public signingBytes(): Uint8Array {
        const { value: _, ...signed } = this.json;
        return canonicalJSONBytes(signed);
    }

    public digest(): string {
        return toHex(hash('sha256', canonicalJSONBytes(this.json)));
    }

}


export type CustomerConsentStatus =
    | 'bilateral-receipt-verified'
    | 'driver-pinned-receipt-verified'
    | 'not-proven'
    | 'invalid';

export interface CustomerConsentVerification {
    readonly status:                   CustomerConsentStatus;
    readonly customerIdentity:         'ephemeral-unlinked';
    readonly driverOrigin:             'caller-pinned' | 'unpinned';
    readonly role?:                    'chargingStationOperator' | 'eMobilityProvider';
    readonly signer?:                  string;
    readonly keyId?:                   string;
    readonly ephemeralKeyThumbprint?:  string;
    readonly receiptDigest?:           string;
    readonly consentedAt?:             number;
    readonly countersignedAt?:         number;
    readonly detail:                   string;
}

export interface VerifyCustomerConsentOptions {
    readonly evseId:                string;
    readonly chargingStarted:       number;
    readonly now:                   number;
    readonly chargingMode?:         string;
    readonly tariff?:               JSONObject;
    readonly statement?:            PriceStatement | JSONObject;
    readonly offer?:                JSONObject;
    readonly providerId?:           string;
    readonly provider?:             JSONObject;
    readonly providerSigningKeys?:  readonly POIPublicKey[];
    readonly excludedKeyMaterial?:  readonly string[];
    readonly revocations?:          HistoricalMeterPolicy['revocations'];
    readonly policy?:               CustomerConsentPolicy;
}


/**
 * Verifies a customer consent receipt against a verified charging station and the session's selected commercial terms
 * (SPECIFICATION.md, section 14.9).
 */
export function verifyCustomerConsentReceipt(
    receiptValue:  JSONValue | undefined,
    station:       VerifiedChargingStation,
    options:       VerifyCustomerConsentOptions,
): CustomerConsentVerification {

    if (!Number.isFinite(options.chargingStarted) ||
        !Number.isFinite(options.now)             ||
        options.chargingStarted > options.now     ||
        !isValidConsentPolicy(options.policy))
        throw new POIError('Invalid customer consent evaluation context');

    for (const item of options.revocations ?? [])
        if (!Number.isFinite(item.invalidFrom))
            throw new POIError('Invalid compromise time');

    let expectedHashes: CustomerConsentHashes;
    try {
        expectedHashes = customerConsentHashes({
            ...(options.tariff    === undefined ? {} : { tariff:         options.tariff }),
            ...(options.statement === undefined ? {} : { priceStatement: options.statement }),
            ...(options.offer     === undefined ? {} : { offer:          options.offer }),
        });
    }
    catch {
        throw new POIError('Invalid customer consent evaluation context');
    }

    const cpoIdentityKeys  = POIPublicKey.parseAll(station.operator['identityKeys']  ?? [], 'CPO identity keys');
    const provSigningKeys  = options.provider === undefined ? [] : POIPublicKey.parseAll(options.provider['signingKeys']  ?? [], 'EMSP signing keys');
    const provIdentityKeys = options.provider === undefined ? [] : POIPublicKey.parseAll(options.provider['identityKeys'] ?? [], 'EMSP identity keys');

    if (receiptValue === undefined || receiptValue === null)
        return Object.freeze({
            status:           'not-proven',
            customerIdentity: 'ephemeral-unlinked',
            driverOrigin:     'unpinned',
            detail:           'No customer consent receipt supplied',
        });

    let receipt: CustomerConsentReceipt;
    try {
        receipt = CustomerConsentReceipt.parse(receiptValue);
    }
    catch (error) {
        return Object.freeze({
            status:           'invalid',
            customerIdentity: 'ephemeral-unlinked',
            driverOrigin:     'unpinned',
            detail:           error instanceof Error ? error.message : String(error),
        });
    }

    const consent      = receipt.consent;
    const providerKeys = options.providerSigningKeys ?? provSigningKeys;
    const providerId   = options.providerId ?? (options.provider === undefined ? undefined : asText(options.provider['@id']));
    const excluded     = new Set<string>(options.excludedKeyMaterial ?? []);

    for (const key of [ ...station.operatorSigningKeys, ...cpoIdentityKeys, ...providerKeys, ...provIdentityKeys ])
        excluded.add(toHex(key.key.thumbprint()));

    const invalid = (detail: string): CustomerConsentVerification => Object.freeze({
        status:                 'invalid',
        customerIdentity:       'ephemeral-unlinked',
        driverOrigin:           'unpinned',
        ephemeralKeyThumbprint: consent.ephemeralKey.id,
        consentedAt:            consent.consentedAt,
        countersignedAt:        receipt.countersignedAt,
        detail,
    });

    if (excluded.has(consent.ephemeralKey.id))
        return invalid('An RNO, CPO or EMSP key cannot serve as an ephemeral customer consent key');

    try {
        consent.verifySignature();
    }
    catch (error) {
        return invalid(error instanceof Error ? error.message : String(error));
    }

    if (consent.roamingNetworkId !== station.roamingNetwork.id ||
        consent.evseId           !== options.evseId            ||
        receipt.countersignedAt  >   options.chargingStarted   ||
        options.chargingStarted  >   consent.notAfter          ||
        receipt.countersignedAt  >   options.now)
        return invalid('Customer consent receipt does not cover this EVSE, network or session start time');

    let signerKey: POIPublicKey | undefined;

    if (receipt.role === 'chargingStationOperator') {
        if (receipt.signer !== asText(station.operator['@id']))
            return invalid('Unauthorized, expired or compromised consent receipt countersigner');
        signerKey = station.operatorSigningKeys.find(item => item.id === receipt.keyId);
    }
    else {
        if (providerId === undefined || receipt.signer !== providerId)
            return invalid('Unauthorized, expired or compromised consent receipt countersigner');
        signerKey = providerKeys.find(item => item.id === receipt.keyId);
    }

    const compromised = (options.revocations ?? []).some(
        item => item.keyId === signerKey?.id && receipt.countersignedAt >= item.invalidFrom,
    );

    if (signerKey === undefined                           ||
        !signerKey.isValidAt(receipt.countersignedAt)     ||
        !signerKey.isValidAt(options.chargingStarted)     ||
        !signerKey.maySign('priceStatements')             ||
        compromised)
        return invalid('Unauthorized, expired or compromised consent receipt countersigner');

    try {
        verifySignature(receipt.algorithm, signerKey.key, receipt.signingBytes(), receipt.value);
    }
    catch {
        return invalid('Invalid consent receipt countersignature');
    }

    const expectedTariffId = options.tariff === undefined ? undefined : asText(options.tariff['@id']);
    const expectedOfferId  = options.offer  === undefined ? undefined : asText(options.offer['@id']);

    if ((options.chargingMode !== undefined && consent.chargingMode        !== options.chargingMode) ||
        (providerId           !== undefined && consent.eMobilityProviderId !== providerId)           ||
        consent.chargingTariffId      !== expectedTariffId                                           ||
        consent.tariffSHA256          !== expectedHashes.tariffSHA256                                ||
        consent.priceStatementDigest  !== expectedHashes.priceStatementDigest                        ||
        consent.priceStatementSHA256  !== expectedHashes.priceStatementSHA256                        ||
        consent.chargingTariffOfferId !== expectedOfferId                                            ||
        consent.offerSHA256           !== expectedHashes.offerSHA256)
        return invalid('Customer consent receipt does not bind the exact selected session terms');

    const receiptDigest = receipt.digest();
    const policy        = options.policy;

    if ((policy?.expectedEphemeralKeyThumbprint !== undefined && consent.ephemeralKey.id !== policy.expectedEphemeralKeyThumbprint) ||
        (policy?.expectedReceiptSHA256          !== undefined && receiptDigest           !== policy.expectedReceiptSHA256))
        return invalid('Customer consent receipt does not match the caller-pinned consent');

    const pinned = policy?.expectedEphemeralKeyThumbprint !== undefined ||
                   policy?.expectedReceiptSHA256          !== undefined;

    return Object.freeze({
        status:                 pinned ? 'driver-pinned-receipt-verified' : 'bilateral-receipt-verified',
        customerIdentity:       'ephemeral-unlinked',
        driverOrigin:           pinned ? 'caller-pinned' : 'unpinned',
        role:                   receipt.role,
        signer:                 receipt.signer,
        keyId:                  signerKey.id,
        ephemeralKeyThumbprint: consent.ephemeralKey.id,
        receiptDigest,
        consentedAt:            consent.consentedAt,
        countersignedAt:        receipt.countersignedAt,
        detail:                 pinned
                                    ? 'Customer consent receipt verified against caller-pinned ephemeral consent and counterparty pre-start signature'
                                    : 'Bilateral pre-start customer consent receipt verified',
    });

}
