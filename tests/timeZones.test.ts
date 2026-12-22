import moment from 'moment-timezone';
import { expect, test } from 'vitest';
import { knownTimeZone, offsetFor } from '../src/network/timeZones.ts';
import { TIME_ZONE_DATABASE_VERSION } from '../src/index.ts';

test('matches the source database immediately before and at every published regional transition', () => {
    expect(TIME_ZONE_DATABASE_VERSION).toBe(moment.tz.dataVersion);
    for (const name of moment.tz.names()) {
        const region = /^(Africa|America|Antarctica|Arctic|Asia|Atlantic|Australia|Europe|Indian|Pacific)\//.test(name);
        expect(knownTimeZone(name)).toBe(region);
        if (!region) continue;
        const zone = moment.tz.zone(name);
        if (zone === null) throw new Error(name);
        const offset = offsetFor(name);
        const compare = (ms: number): void => {
            if (Math.round(offset(ms) * 60) !== Math.round(-zone.utcOffset(ms) * 60))
                throw new Error(name + ' at ' + new Date(ms).toISOString());
        };
        compare(Date.UTC(1800, 0));
        compare(Date.UTC(2100, 0));
        compare(Date.UTC(2500, 0) - 1);
        for (const ms of zone.untils) {
            if (!Number.isFinite(ms)) continue;
            compare(ms - 1);
            compare(ms);
        }
    }
});

test('preserves region spelling and repeats only the final 400-year calendar cycle', () => {
    for (const name of ['Asia/KOLKATA', 'Asia/CALCUTTA', 'UTC', 'constructor', '__proto__'])
        expect(() => offsetFor(name)).toThrow(RangeError);
    const berlin = offsetFor('Europe/Berlin');
    expect(berlin(Date.UTC(2500, 0))).toBe(60);
    expect(berlin(Date.UTC(9999, 6))).toBe(120);
    expect(offsetFor('Australia/Lord_Howe')(Date.UTC(2600, 0))).toBe(660);
    expect(offsetFor('Asia/Kathmandu')(Date.UTC(2026, 0))).toBe(345);
});
