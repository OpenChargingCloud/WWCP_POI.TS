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
    customerConsentHashes,
    parseCustomerConsentPolicy,
    parseJSON,
    POIError,
} from '../src/index.ts';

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

it('checks provider key validity at start and compromise at countersigning independently', () => {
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
