import { describe, expect, it } from 'vitest';

import {
    calculateChargingSessionCost,
    calculateChargingSessionCostFromJSON,
    Decimal,
    NetDecimal,
    POIError,
    TARIFF_CALCULATION_PROFILE,
    writeAmount,
    type JSONObject,
} from '../src/index.ts';

const TS = '2026-01-01T00:00:00.000Z';
const meta = { created: TS, lastChange: TS };

describe('calculateChargingSessionCost', () => {
    it('exposes the normative profile identifier and prices typed period inputs identically to JSON inputs', () => {
        expect(TARIFF_CALCULATION_PROFILE).toBe('wwcp-poi-tariff-calculation/v1');

        const tariff: JSONObject = {
            '@id': 'DE*GEF*T1',
            currency: 'EUR',
            elements: [
                {
                    priceComponents: [
                        { type: 'FLAT', price: 1, vat: 19 },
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
                    endTimestamp: '2026-10-17T19:00:00.000Z',
                    energyKWh: NetDecimal.parse('22.500') ?? NetDecimal.ZERO,
                },
            ],
            tariff,
        });

        expect(cost.currency).toBe('EUR');
        expect(writeAmount(cost.totalExcludingVAT, 'EUR')).toBe('10.00');
        expect(cost.totalIncludingVAT !== undefined ? writeAmount(cost.totalIncludingVAT, 'EUR') : undefined).toBe('11.90');
        expect(cost.totalVAT !== undefined ? writeAmount(cost.totalVAT, 'EUR') : undefined).toBe('1.90');

        expect(() =>
            calculateChargingSessionCost({
                periods: [
                    {
                        startTimestamp: '2026-10-17T18:00:00.000Z',
                        endTimestamp: '2026-10-17T19:00:00.000Z',
                        energyKWh: 22.5,
                    },
                ],
                tariff,
            }),
        ).toThrow(POIError);
    });
});

describe('session cost boundaries', () => {
    const end = '2026-01-01T01:00:00.000Z';
    const period = { startTimestamp: TS, endTimestamp: end, energyKWh: 1 };
    const tariff = {
        '@id': 'DE*GEF*T1',
        ...meta,
        currency: 'EUR',
        elements: [{ priceComponents: [{ type: 'ENERGY', price: 1, stepSize: 1, vat: 19 }] }],
    };
    const cost = (
        properties: JSONObject,
        periods: JSONObject[] = [period],
    ): ReturnType<typeof calculateChargingSessionCostFromJSON> =>
        calculateChargingSessionCostFromJSON({ tariff: { ...tariff, ...properties }, periods });

    it('enforces the period count and continuity with UTC and charging defaults', () => {
        const empty = { ...period, endTimestamp: TS, energyKWh: 0 };
        const periods = Array<JSONObject>(1023).fill(empty);
        expect(writeAmount(cost({}, [...periods, period]).totalExcludingVAT, 'EUR')).toBe('1.00');
        expect(() => cost({}, [...periods, empty, period])).toThrow(/1024/);
        expect(() => cost({}, [])).toThrow();
        expect(() => cost({}, [period, period])).toThrow();
        expect(() => cost({}, [empty, { ...period, startTimestamp: '2026-01-01T00:00:00.001Z' }])).toThrow();
    });

    it('includes the lower tariff bound and excludes the upper bound even at zero duration', () => {
        const bounds = { validFrom: TS, validUntil: end };
        expect(cost(bounds).currency).toBe('EUR');
        expect(cost(bounds, [{ ...period, endTimestamp: TS, energyKWh: 0 }]).currency).toBe('EUR');
        expect(() => cost(bounds, [{ ...period, startTimestamp: end, energyKWh: 0 }])).toThrow();
        expect(() => cost({ validFrom: end })).toThrow();
        for (const key of ['validFrom', 'validUntil'])
            for (const value of [false, 0, null, 'invalid']) expect(() => cost({ [key]: value })).toThrow();
    });

    it('clamps net and gross separately and omits unknown VAT for binding limits', () => {
        for (const [field, net, gross] of [
            ['minPrice', '2', '2.38'],
            ['maxPrice', '0.5', '0.6'],
        ] as const) {
            const excludingVAT = Decimal.parse(net);
            const known = cost({ [field]: { excludingVAT, includingVAT: Decimal.parse(gross) } });
            expect(known.totalIncludingVAT?.toString()).toBe(gross);
            const unknown = cost({ [field]: { excludingVAT } });
            expect(unknown.totalExcludingVAT.toString()).toBe(net);
            expect(unknown.totalIncludingVAT).toBeUndefined();
            expect(unknown.totalVAT).toBeUndefined();
        }
    });
});
