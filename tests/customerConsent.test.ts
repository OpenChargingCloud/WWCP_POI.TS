import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { chargyDocument } from './conformance.ts';

import {
    CUSTOMER_CONSENT_CONTEXT,
    CUSTOMER_CONSENT_RECEIPT_CONTEXT,
    CustomerConsent,
    CustomerConsentReceipt,
    TrustAnchor,
    KeyStatement,
    TrustContext,
    verifyChargingStation,
    ChargingStationProof,
    historicalOperatorContext,
    verifyCustomerConsentReceipt,
    canonicalJSONBytes,
    type JSONObject,
    type VerifiedChargingStation,
    type VerifyCustomerConsentOptions,
    customerConsentHashes,
    parseCustomerConsentPolicy,
    parseJSON,
    POIError,
} from '../src/index.ts';
import { asText, defined } from './helpers.ts';

describe('customerConsent', () => {
    it('exposes the normative JSON-LD contexts, computes hashes, and validates local consent policies', () => {
        expect(CUSTOMER_CONSENT_CONTEXT).toBe('https://open.charging.cloud/contexts/wwcp/customerConsent/v1');
        expect(CUSTOMER_CONSENT_RECEIPT_CONTEXT).toBe('https://open.charging.cloud/contexts/wwcp/customerConsentReceipt/v1');

        const tariff = parseJSON(
            '{"@id":"DE*GEF*T1","currency":"EUR","elements":[{"priceComponents":[{"type":"ENERGY","price":0.35,"stepSize":1}]}],"created":"2026-01-01T00:00:00.000Z","lastChange":"2026-01-01T00:00:00.000Z"}',
        );
        if (typeof tariff !== 'object' || tariff === null || Array.isArray(tariff) || 'mantissa' in tariff)
            throw new Error('Expected JSONObject');

        const hashes = customerConsentHashes({ tariff });
        expect(hashes.tariffSHA256).toMatch(/^[0-9a-f]{64}$/u);
        expect(hashes.priceStatementDigest).toBeUndefined();
        expect(hashes.offerSHA256).toBeUndefined();

        const policy = parseCustomerConsentPolicy({
            expectedEphemeralKeyThumbprint: 'a'.repeat(64),
        });
        expect(policy.expectedEphemeralKeyThumbprint).toBe('a'.repeat(64));

        expect(() => parseCustomerConsentPolicy({ expectedReceiptSHA256: 'not-hex' })).toThrow(POIError);
    });
});

function consentDocument(pointer: string, file = 'consent-valid.chargy'): JSONObject {
    return chargyDocument({ documents: 'chargy', file: 'POIPrices/' + file, pointer }) as JSONObject;
}

const cpo = consentDocument('/poiEvidence/priceEvidence/consentReceipt');
const emp = consentDocument('/empReceipt', 'consent-vectors.json');

it('accepts both nonce sizes, the full fifteen minute consent window and either countersigning endpoint', () => {
    const raw = cpo['consent'] as JSONObject;
    const end = new Date(Date.parse(raw['consentedAt'] as string) + 900000).toISOString();
    for (const nonce of ['ab'.repeat(16), 'ba'.repeat(64)]) {
        const consent = { ...raw, nonce, notAfter: end };
        for (const countersignedAt of [raw['consentedAt'] as string, end])
            expect(CustomerConsentReceipt.parse({ ...cpo, consent, countersignedAt }).consent.nonce).toBe(nonce);
    }
});

it('rejects malformed consent nonces, windows and ephemeral key metadata', () => {
    const raw = cpo['consent'] as JSONObject;
    const start = Date.parse(raw['consentedAt'] as string);
    for (const nonce of ['a'.repeat(31), 'a'.repeat(33), 'a'.repeat(130), 'AB'.repeat(16)])
        expect(() => CustomerConsent.parse({ ...raw, nonce })).toThrow(/nonce/);
    for (const offset of [0, -1, 900001])
        expect(() => CustomerConsent.parse({ ...raw, notAfter: new Date(start + offset).toISOString() })).toThrow();
    for (const field of ['holder', 'usages', 'notBefore', 'notAfter'])
        expect(() =>
            CustomerConsent.parse({ ...raw, ephemeralKey: { ...(raw['ephemeralKey'] as JSONObject), [field]: 'extra' } }),
        ).toThrow();
    for (const time of [start - 1, Date.parse(raw['notAfter'] as string) + 1])
        expect(() => CustomerConsentReceipt.parse({ ...cpo, countersignedAt: new Date(time).toISOString() })).toThrow();
});

it('computes both signature inputs and the complete digest independently for CPO and provider receipts', () => {
    for (const raw of [cpo, emp]) {
        const receipt = CustomerConsentReceipt.parse(raw);
        const outer = { ...raw };
        delete outer['value'];
        const inner = { ...(outer['consent'] as JSONObject) };
        delete inner['value'];
        expect(receipt.consent.signingBytes()).toEqual(canonicalJSONBytes(inner));
        expect(receipt.signingBytes()).toEqual(canonicalJSONBytes(outer));
        expect(receipt.digest()).toBe(createHash('sha256').update(canonicalJSONBytes(raw)).digest('hex'));
        const replaced = CustomerConsentReceipt.parse({ ...raw, value: 'AA==' });
        expect(replaced.signingBytes()).toEqual(receipt.signingBytes());
        expect(replaced.digest()).not.toBe(receipt.digest());
    }
});

it('rejects incomplete or malformed tariff, statement and offer identifier hash pairs', () => {
    for (const receipt of [cpo, emp]) {
        const raw = receipt['consent'] as JSONObject;
        for (const field of [
            'chargingTariffId',
            'tariffSHA256',
            'priceStatementDigest',
            'priceStatementSHA256',
            'chargingTariffOfferId',
            'offerSHA256',
        ]) {
            if (!(field in raw)) continue;
            const partial = { ...raw };
            Reflect.deleteProperty(partial, field);
            expect(() => CustomerConsent.parse(partial)).toThrow();
            if (!field.endsWith('Id')) expect(() => CustomerConsent.parse({ ...raw, [field]: 'F'.repeat(64) })).toThrow();
        }
    }
    const withoutTariff = { ...(cpo['consent'] as JSONObject) };
    delete withoutTariff['chargingTariffId'];
    delete withoutTariff['tariffSHA256'];
    expect(() => CustomerConsent.parse(withoutTariff)).toThrow();
});

interface ProviderCase {
    readonly station: VerifiedChargingStation;
    readonly receipt: CustomerConsentReceipt;
    readonly provider: JSONObject;
    readonly chargingStarted: number;
    readonly options: VerifyCustomerConsentOptions;
}

function providerCase(): ProviderCase {
    const bootstrap = consentDocument('/poiEvidence/bootstrap');
    const anchor = TrustAnchor.parse(bootstrap['trustAnchor'] as string);
    const chargingStarted = Date.parse('2026-06-01T10:00:00.000Z');
    const evseId = 'DE*POI*E1*1';
    const context = TrustContext.create(anchor, KeyStatement.parse((bootstrap['keyStatement'] as JSONObject)['keyStatement']), {
        trustedIdentityKeyIds: anchor.keys,
        at: chargingStarted,
    });
    const proof = consentDocument('/poiEvidence/priceEvidence/chargingStationProof');
    const operator = ChargingStationProof.parse(proof).roamingNetwork['operator'] ?? null;
    const station = verifyChargingStation(historicalOperatorContext(context, operator, chargingStarted), proof, { evseId });
    const receipt = CustomerConsentReceipt.parse(emp);
    const provider = consentDocument('/empProvider', 'consent-vectors.json');
    const options = {
        evseId,
        chargingStarted,
        now: chargingStarted,
        providerId: 'DE-GDF',
        provider,
        offer: consentDocument('/empOffer', 'consent-vectors.json'),
    };
    return { station, receipt, provider, chargingStarted, options };
}

it('checks provider key validity at start and compromise at countersigning independently', () => {
    const { station, receipt, provider, chargingStarted, options } = providerCase();
    for (const offset of [0, 1]) {
        const revocations = [{ keyId: receipt.keyId, invalidFrom: receipt.countersignedAt + offset }];
        expect(verifyCustomerConsentReceipt(emp, station, { ...options, revocations }).status).toBe(
            offset === 0 ? 'invalid' : 'bilateral-receipt-verified',
        );
    }
    for (const offset of [-1, 0]) {
        const signingKeys = (provider['signingKeys'] as JSONObject[]).map(k => ({
            ...k,
            notAfter: new Date(chargingStarted + offset).toISOString(),
        }));
        expect(verifyCustomerConsentReceipt(emp, station, { ...options, provider: { ...provider, signingKeys } }).status).toBe(
            offset === 0 ? 'bilateral-receipt-verified' : 'invalid',
        );
    }
});

// D103 of WWCPPOIConformanceTests: null is a receipt given, and none that can be read.
it('reports only a receipt that is not given as not proven, and null or another value as invalid', () => {
    const { station, options } = providerCase();
    expect(verifyCustomerConsentReceipt(undefined, station, options)).toMatchObject({
        status: 'not-proven',
        detail: 'No customer consent receipt supplied',
    });
    for (const receiptValue of [null, '', false, []])
        expect(verifyCustomerConsentReceipt(receiptValue, station, options), JSON.stringify(receiptValue)).toEqual({
            status: 'invalid',
            customerIdentity: 'ephemeral-unlinked',
            driverOrigin: 'unpinned',
            detail: 'Customer consent receipt must be a JSON object!',
        });
});

// D104 of WWCPPOIConformanceTests: the keys of a provider given as JSON are read as those of one in the content (4.1).
it('takes a provider whose keys the content of a roaming network takes', () => {
    const { station, provider, options } = providerCase();
    const { identityKeys: _, ...withoutIdentityKeys } = provider;
    const [signingKey] = provider['signingKeys'] as JSONObject[];
    for (const [name, given] of Object.entries({
        'as it is': provider,
        'without identity keys': withoutIdentityKeys,
        'with no identity key': { ...provider, identityKeys: [] },
        'of a key signing price statements': { ...provider, signingKeys: [{ ...signingKey, usages: ['priceStatements'] }] },
    }))
        expect(verifyCustomerConsentReceipt(emp, station, { ...options, provider: given }).status, name).toBe(
            'bilateral-receipt-verified',
        );
});

it('refuses a provider for the keys the content of a roaming network refuses, in the words of WWCP_POI3', () => {
    const { station, provider, options } = providerCase();
    const [signingKey] = provider['signingKeys'] as [JSONObject];
    // Another key than the signing key: that of the operator who countersigned the other receipt.
    const operatorKey = defined(station.operatorSigningKeys[0]);
    const identityKey: JSONObject = { '@id': operatorKey.id, key: defined(operatorKey.json['key']) };
    const of = "of the e-mobility provider 'DE-GDF'";
    const refused: readonly (readonly [JSONObject, string])[] = [
        [{ signingKeys: [signingKey, signingKey] }, `A signing key ${of} must not be given twice!`],
        [{ identityKeys: [identityKey, identityKey] }, `An identity key ${of} must not be given twice!`],
        [{ signingKeys: [{ ...signingKey, colour: 'green' }] }, "must not name the property 'colour'!"],
        [{ signingKeys: null }, 'The signing key must be a JSON array!'],
        [{ signingKeys: signingKey }, 'The signing key must be a JSON array!'],
        [{ identityKeys: null }, 'The identity key must be a JSON array!'],
        [
            { identityKeys: [signingKey] },
            `The key '${asText(signingKey['@id'])}' ${of} must not be both a signing and an identity key!`,
        ],
        [
            { identityKeys: [{ ...identityKey, usages: ['priceStatements'] }] },
            `The identity key '${asText(identityKey['@id'])}' ${of} names no usages: they are of signing keys!`,
        ],
        [
            { signingKeys: [{ ...signingKey, usages: ['calibrationCertificates', 'priceStatements'] }] },
            `The signing key '${asText(signingKey['@id'])}' ${of} may not name the usage 'calibrationCertificates'!`,
        ],
    ];
    expect(
        verifyCustomerConsentReceipt(emp, station, { ...options, provider: { ...provider, identityKeys: [identityKey] } }).status,
    ).toBe('bilateral-receipt-verified');
    for (const [keys, message] of refused) {
        const given = { ...options, provider: { ...provider, ...keys } };
        expect(() => verifyCustomerConsentReceipt(emp, station, given), message).toThrow(message);
        if (message.includes(of))
            expect(() => verifyCustomerConsentReceipt(emp, station, given), message).toThrow(new POIError(message));
        // The provider is the caller's: it is refused with no receipt as well.
        expect(() => verifyCustomerConsentReceipt(undefined, station, given), message).toThrow(POIError);
    }
    // Without its identification, the provider is named as the caller names it.
    const { '@id': _, ...unnamed } = provider;
    expect(() =>
        verifyCustomerConsentReceipt(emp, station, {
            ...options,
            provider: { ...unnamed, signingKeys: [signingKey, signingKey] },
        }),
    ).toThrow(`A signing key ${of} must not be given twice!`);
});
