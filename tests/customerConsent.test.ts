import { describe, expect, it } from 'vitest';

import {
    CUSTOMER_CONSENT_CONTEXT,
    CUSTOMER_CONSENT_RECEIPT_CONTEXT,
    customerConsentHashes,
    parseCustomerConsentPolicy,
    parseJSON,
    POIError,
} from '../src/index.ts';


describe('customerConsent', () => {

    it('exposes the normative JSON-LD contexts, computes hashes, and validates local consent policies', () => {

        expect(CUSTOMER_CONSENT_CONTEXT).toBe('https://open.charging.cloud/contexts/wwcp/customerConsent/v1');
        expect(CUSTOMER_CONSENT_RECEIPT_CONTEXT).toBe('https://open.charging.cloud/contexts/wwcp/customerConsentReceipt/v1');

        const tariff = parseJSON('{"@id":"DE*GEF*T1","currency":"EUR","elements":[{"priceComponents":[{"type":"ENERGY","price":0.35,"stepSize":1}]}],"created":"2026-01-01T00:00:00.000Z","lastChange":"2026-01-01T00:00:00.000Z"}');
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
