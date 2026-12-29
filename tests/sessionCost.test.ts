import { describe, expect, it } from 'vitest';

import {
    calculateChargingSessionCost,
    calculateChargingSessionCostFromJSON,
    Decimal,
    NetDecimal,
    parseJSON,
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

    /** The request of WWCP_POI3's tests (d063004): 10 kWh within 30 minutes. */
    const session = {
        periods: [
            {
                endTimestamp: '2026-10-17T10:30:00.000Z',
                energyKWh: 10,
                startTimestamp: '2026-10-17T10:00:00.000Z',
            },
        ],
        tariff: {
            '@id': 'DE*GEF*T1',
            created: TS,
            currency: 'EUR',
            elements: [
                { priceComponents: [{ price: 4, stepSize: 1, type: 'ENERGY', vat: 19 }] },
                {
                    priceComponents: [{ price: 6, stepSize: 1, type: 'TIME', vat: 19 }],
                    restrictions: { endTime: '23:00', minDuration: 600 },
                },
            ],
            lastChange: TS,
            validFrom: '2026-10-17T00:00:00.000Z',
            validUntil: '2026-10-18T00:00:00.000Z',
        },
    };

    /** What the calculation says of that request, one text of it replaced: a total or a reason. */
    const outcome = (old: string, replacement: string): string => {
        const text = JSON.stringify(session);
        expect(text.split(old)).toHaveLength(2);
        return outcomeOf(text.replace(old, replacement));
    };

    const outcomeOf = (request: string): string => {
        try {
            return calculateChargingSessionCostFromJSON(parseJSON(request)).totalExcludingVAT.toString();
        } catch (e) {
            expect(e).toBeInstanceOf(POIError);
            return e instanceof Error ? e.message : '';
        }
    };

    it('refuses numbers a decimal does not hold, given or calculated, in the words of WWCP_POI3', () => {
        const beyond = 'The cost of the charging session exceeds the range it can be calculated in!';
        const duration = (seconds: string): string =>
            `Duration restriction '${seconds}' has sub-100ns precision or exceeds supported range!`;

        // 10 kWh at 4 € and 20 minutes at 6 € an hour.
        expect(outcome('"energyKWh":10', '"energyKWh":10')).toBe('42');
        expect(outcome('"energyKWh":10', '"energyKWh":10000000000000000000')).toBe('40000000000000000002');
        expect(outcome('"minDuration":600', '"minDuration":461168601842.7387903')).toBe('40');

        // Given.
        expect(outcome('"energyKWh":10', '"energyKWh":79228162514264337593543950336')).toBe(
            "The 'energyKWh' exceeds Decimal range!",
        );
        expect(outcome('"energyKWh":10', '"energyKWh":10,"powerW":79228162514264337593543950336')).toBe(
            "The 'powerW' exceeds Decimal range!",
        );
        for (const seconds of ['461168601842.7387904', '7922816251426433759354395033.5'])
            expect(outcome('"minDuration":600', `"minDuration":${seconds}`)).toBe(duration(seconds));

        // Calculated: the Wh of the kWh, and the price of the Wh.
        expect(outcome('"energyKWh":10', '"energyKWh":79228162514264337593543950335')).toBe(beyond);
        expect(outcome('"energyKWh":10', '"energyKWh":79228162514264337593543951')).toBe(beyond);
        expect(outcome('"price":4', '"price":7922816251426433759354395033.5')).toBe(beyond);
    });

    it('hides no error that is none of the range', () => {
        const failure = new RangeError('Another one');
        const periods = new Proxy([period], {
            get: (target, property): unknown => {
                if (property === 'map') throw failure;
                return Reflect.get(target, property);
            },
        });

        expect(() => calculateChargingSessionCost({ tariff, periods })).toThrow(failure);
    });

    it('applies no element of a duration or an energy limited to 0, as 0 is not below 0', () => {
        const flat = (restrictions: JSONObject, end: string, energyKWh: number): string =>
            outcomeOf(
                JSON.stringify({
                    periods: [{ startTimestamp: TS, endTimestamp: end, energyKWh }],
                    tariff: {
                        ...tariff,
                        elements: [
                            { priceComponents: [{ type: 'FLAT', price: 1, vat: 19 }], restrictions },
                            { priceComponents: [{ type: 'FLAT', price: 2, vat: 19 }] },
                        ],
                    },
                }),
            );

        // A period without duration or energy is one below 1 s and 1 Wh.
        expect(flat({ minDuration: 0, maxDuration: 1 }, TS, 0)).toBe('1');
        expect(flat({ minEnergy: 0, maxEnergy: 1 }, end, 0)).toBe('1');

        expect(flat({ minDuration: 0, maxDuration: 0 }, TS, 0)).toBe('2');
        expect(flat({ minEnergy: 0, maxEnergy: 0 }, end, 0)).toBe('2');
        expect(flat({ minEnergy: 0, maxEnergy: 0 }, end, 1)).toBe('2');
    });

    it('applies an element of equal limits of power or current at exactly that value', () => {
        for (const [measured, least, greatest] of [
            ['powerW', 'minPower', 'maxPower'],
            ['currentA', 'minCurrent', 'maxCurrent'],
        ] as const)
            for (const [limit, value, total] of [
                [16, 16, '1'],
                [0, 0, '1'],
                [16, 15, '2'],
                [16, 17, '2'],
                [0, 1, '2'],
            ] as const) {
                const elements = [
                    {
                        priceComponents: [{ type: 'FLAT', price: 1, vat: 19 }],
                        restrictions: { [least]: limit, [greatest]: limit },
                    },
                    { priceComponents: [{ type: 'FLAT', price: 2, vat: 19 }] },
                ];
                expect(
                    outcomeOf(JSON.stringify({ periods: [{ ...period, [measured]: value }], tariff: { ...tariff, elements } })),
                ).toBe(total);
            }
    });

    it('refuses the hour 24 in the timestamps of a session and its tariff and in the times of a restriction', () => {
        const timestamp = (property: string): string =>
            `The '${property}' must be a UTC millisecond timestamp ('yyyy-MM-ddTHH:mm:ss.fffZ')!`;

        // Until midnight, the time from 10:10 to 23:00 at 6 € an hour.
        expect(outcome('"endTimestamp":"2026-10-17T10:30', '"endTimestamp":"2026-10-18T00:00')).toBe('117');
        expect(outcome('"startTimestamp":"2026-10-17T10:00:00', '"startTimestamp":"2026-10-17T10:24:24')).toBe('40');

        for (const [old, replacement, reason] of [
            ['"endTimestamp":"2026-10-17T10:30', '"endTimestamp":"2026-10-17T24:00', timestamp('endTimestamp')],
            ['"startTimestamp":"2026-10-17T10', '"startTimestamp":"2026-10-16T24', timestamp('startTimestamp')],
            [
                '"validUntil":"2026-10-18T00',
                '"validUntil":"2026-10-17T24',
                "Invalid end of the validity '2026-10-17T24:00:00.000Z'!",
            ],
            ['"created":"2026-01-01T00', '"created":"2025-12-31T24', "Invalid creation timestamp '2025-12-31T24:00:00.000Z'!"],
            ['"endTime":"23:00"', '"endTime":"24:00"', "Invalid endTime '24:00', expected HH:mm!"],
            ['"endTime":"23:00"', '"startTime":"24:00"', "Invalid startTime '24:00', expected HH:mm!"],
        ] as const)
            expect(outcome(old, replacement)).toBe(reason);
    });

    describe('of the validity of the tariff', () => {
        const at = (time: string): string => `2026-10-17T${time}:00.000Z`;
        const during = (start: string, end: string, mode = 'charging'): JSONObject => ({
            startTimestamp: at(start),
            endTimestamp: at(end),
            energyKWh: mode === 'charging' ? 5 : 0,
            mode,
        });
        /** The periods priced by the tariff valid from and until the given times of the day, and by an offer. */
        const priced = (validFrom: string, validUntil: string, periods: JSONObject[], offer?: JSONObject): string =>
            outcomeOf(
                JSON.stringify({
                    periods,
                    tariff: { ...session.tariff, validFrom: at(validFrom), validUntil: at(validUntil) },
                    ...(offer === undefined ? {} : { offer }),
                }),
            );
        const offer = (notAfter: string, terms: JSONObject): JSONObject => ({
            '@id': 'gef-morning',
            chargingStationOperatorIds: ['DE*GEF'],
            ...meta,
            name: { en: 'Morning' },
            notAfter: at(notAfter),
            ...terms,
        });
        const half = { discount: { percent: 50 } };
        const own = {
            chargingTariff: {
                currency: 'EUR',
                elements: [{ priceComponents: [{ price: 2, stepSize: 1, type: 'ENERGY', vat: 19 }] }],
            },
        };

        it('prices a session begun within the validity of its tariff whole, however long it lasts and is cut', () => {
            // The second period begins after it: 10 kWh * 4 €/kWh + 20 min * 6 €/h.
            expect(priced('10:00', '10:15', [during('10:00', '10:20'), during('10:20', '10:30')])).toBe('42');
            // Cut at the minDuration of 10 minutes, after a validity of 5.
            expect(priced('10:00', '10:05', [during('10:00', '10:30')])).toBe('22');
            // Begun by its reservation, the validity over when the charging begins.
            expect(priced('09:45', '10:00', [during('09:45', '10:00', 'reservation'), during('10:00', '10:30')])).toBe('22');
            // The discount of an offer is one of the tariff.
            expect(priced('10:00', '10:05', [during('10:00', '10:30')], offer('11:00', half))).toBe('11');
        });

        it('refuses a session begun outside the validity of its tariff, in the words of WWCP_POI3', () => {
            const over =
                "Period 0: slice at '2026-10-17T10:00:00.000Z' is not before the tariff's validUntil '2026-10-17T10:00:00.000Z'!";

            expect(priced('09:00', '10:00', [during('10:00', '10:30')])).toBe(over);
            expect(priced('09:00', '10:00', [during('10:00', '10:30')], offer('11:00', half))).toBe(over);
            expect(priced('10:00', '11:00', [during('09:45', '10:00', 'reservation'), during('10:00', '10:30')])).toBe(
                "Period 0: slice at '2026-10-17T09:45:00.000Z' is before the tariff's validFrom '2026-10-17T10:00:00.000Z'!",
            );
        });

        it('asks no validity of a tariff an offer replaces throughout, but that of one pricing the rest of the session', () => {
            const periods = [during('10:00', '10:20'), during('10:20', '10:30')];

            // Valid from the beginning on: 5 kWh * 2 €/kWh + 5 kWh * 4 €/kWh + 10 min * 6 €/h.
            expect(priced('10:00', '11:00', periods, offer('10:20', own))).toBe('31');
            // Valid when it is to price, but not when the session begins.
            expect(priced('10:10', '11:00', periods, offer('10:20', own))).toBe(
                "Period 0: slice at '2026-10-17T10:00:00.000Z' is before the tariff's validFrom '2026-10-17T10:10:00.000Z'!",
            );
            expect(priced('10:10', '11:00', periods, offer('11:00', own))).toBe('20');
            expect(priced('08:00', '09:00', periods, offer('11:00', own))).toBe('20');
        });
    });

    it('calculates the first and the last day as any other, also a local day before or after them', () => {
        const { validFrom: _from, validUntil: _until, ...tariff } = session.tariff;
        const [energy, time] = tariff.elements;
        const total = (timeZone: string | undefined, start: string, end: string, restriction: JSONObject): string =>
            outcomeOf(
                JSON.stringify({
                    timeZone,
                    periods: [{ startTimestamp: start, endTimestamp: end, energyKWh: 10 }],
                    tariff: {
                        ...tariff,
                        elements: [energy, { ...time, restrictions: { ...time?.restrictions, ...restriction } }],
                    },
                }),
            );

        for (const day of ['0001-01-01', '9999-12-31'])
            expect(total(undefined, `${day}T10:00:00.000Z`, `${day}T10:30:00.000Z`, {})).toBe('42');

        // From 23:00 UTC of 9999-12-31, a Friday, it is Saturday, 10000-01-01, in Berlin.
        const last = (restriction: JSONObject, end = '23:30:00.000'): string =>
            total('Europe/Berlin', '9999-12-31T22:30:00.000Z', `9999-12-31T${end}Z`, restriction);
        expect(last({ daysOfWeek: ['SATURDAY'] })).toBe('43');
        expect(last({ daysOfWeek: ['FRIDAY'] })).toBe('40');
        expect(last({ startDate: '9999-12-31' })).toBe('43');
        expect(last({ endDate: '9999-12-31' })).toBe('40');
        expect(last({ startDate: '9999-12-31' }, '23:59:59.999')).toBe('46');

        // At the beginning of 0001-01-01, a Monday, it is still Sunday in New York.
        const first = (restriction: JSONObject): string =>
            total('America/New_York', '0001-01-01T00:00:00.000Z', '0001-01-01T00:20:00.000Z', restriction);
        expect(first({ daysOfWeek: ['SUNDAY'] })).toBe('41');
        expect(first({ daysOfWeek: ['MONDAY'] })).toBe('40');
        expect(first({ startDate: '0001-01-01' })).toBe('40');
        expect(first({ endDate: '0001-01-01' })).toBe('41');
    });
});
