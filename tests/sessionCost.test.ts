import { describe, expect, it } from 'vitest';

import { calculateChargingSessionCost, Decimal, NetDecimal, POIError, TARIFF_CALCULATION_PROFILE, writeAmount, type JSONObject } from '../src/index.ts';


const TS   = '2026-01-01T00:00:00.000Z';
const meta = { created: TS, lastChange: TS };

describe('calculateChargingSessionCost', () => {

    it('exposes the normative profile identifier and prices typed period inputs identically to JSON inputs', () => {

        expect(TARIFF_CALCULATION_PROFILE).toBe('wwcp-poi-tariff-calculation/v1');

        const tariff: JSONObject = {
            '@id':      'DE*GEF*T1',
            currency:   'EUR',
            elements:   [
                {
                    priceComponents: [
                        { type: 'FLAT',   price: 1,                     vat: 19 },
                        { type: 'ENERGY', price: Decimal.parse('0.40'), stepSize: 1, vat: 19 },
                    ],
                },
            ],
            ...meta,
        };

        const cost = calculateChargingSessionCost({
            timeZone: 'Europe/Berlin',
            periods: [
                {
                    startTimestamp: '2026-10-17T18:00:00.000Z',
                    endTimestamp:   '2026-10-17T19:00:00.000Z',
                    energyKWh:      NetDecimal.parse('22.500') ?? NetDecimal.ZERO,
                },
            ],
            tariff,
        });

        expect(cost.currency).toBe('EUR');
        expect(writeAmount(cost.totalExcludingVAT, 'EUR')).toBe('10.00');
        expect(cost.totalIncludingVAT !== undefined ? writeAmount(cost.totalIncludingVAT, 'EUR') : undefined).toBe('11.90');
        expect(cost.totalVAT          !== undefined ? writeAmount(cost.totalVAT,          'EUR') : undefined).toBe('1.90');

        expect(() => calculateChargingSessionCost({
            periods: [
                {
                    startTimestamp: '2026-10-17T18:00:00.000Z',
                    endTimestamp:   '2026-10-17T19:00:00.000Z',
                    energyKWh:      22.5,
                },
            ],
            tariff,
        })).toThrow(POIError);

    });

});
