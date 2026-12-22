import { describe, expect, it } from 'vitest';

import { parseJSON } from '../src/json/parse.ts';
import { canonicalJSON } from '../src/json/canonical.ts';
import { Decimal } from '../src/json/decimal.ts';
import { cborToJson, decodeDeterministicCbor, deterministicCbor, encodeCbor } from '../src/encoding/cbor.ts';
import { toHex, fromBase64, toBase64, fromBase45, toBase45 } from '../src/encoding/text.ts';

// The test vectors of Styx's canonical JSON and deterministic CBOR (Styx/Illias/JSON/README.md, section 4).
const vectors: Array<[input: string, canonical: string, cbor?: string]> = [
    [
        '{ "b" : 1, "a" : [ 1.0, 1, 1.50, 100, -2, 0.10 ], "aa" : "x", "c" : null, "d" : true }',
        '{"a":[1.0,1,1.50,100,-2,0.10],"aa":"x","b":1,"c":null,"d":true}',
        'a5 6161 86 c482200a 01 c482211896 1864 21 c482210a 6162 01 6163 f6 6164 f5 626161 6178',
    ],
    ['{"aa":1,"b":2,"a":3,"é":4}', '{"a":3,"aa":1,"b":2,"é":4}', 'a4 6161 03 6162 02 626161 01 62c3a9 04'],
    ['{"o":{},"a":[],"s":""}', '{"a":[],"o":{},"s":""}', 'a3 6161 80 616f a0 6173 60'],
    [
        '[22000.0, -1.5, 0.000, 79228162514264337593543950335]',
        '[22000.0,-1.5,0.000,79228162514264337593543950335]',
        '84 c482201a00035b60 c482202e c4822200 c24cffffffffffffffffffffffff',
    ],
    [
        '[18446744073709551615, -9223372036854775809]',
        '[18446744073709551615,-9223372036854775809]',
        '82 1bffffffffffffffff 3b8000000000000000',
    ],
    ['[1.0, 1, 1.50, 0.000, -0.0, 100, 1e-7, 1.5e2, 1E-2]', '[1.0,1,1.50,0.000,0.0,100,0.0000001,150,0.01]'],
    [
        '["1.10 kWh", "2026-10-12T12:00:00Z"]',
        '["1.10 kWh","2026-10-12T12:00:00Z"]',
        '82 68312e3130206b5768 74323032362d31302d31325431323a30303a30305a',
    ],
    ['{"b":1,"a":2,"B":3,"é":4,"aa":5,"😀":6,"｡":7}', '{"B":3,"a":2,"aa":5,"b":1,"é":4,"\\uD83D\\uDE00":6,"｡":7}'],
];

describe('canonical JSON and deterministic CBOR of Styx', () => {
    it('preserves a leading U+FEFF in CBOR text values and distinguishes map keys that differ by it', () => {
        const bytes = Buffer.from('a261780164efbbbf7864efbbbf79', 'hex');
        const value = cborToJson(decodeDeterministicCbor(bytes));
        expect(value).toEqual({ x: 1, '\uFEFFx': '\uFEFFy' });
        expect(toHex(deterministicCbor(value))).toBe(bytes.toString('hex'));
    });

    it('keeps decoded CBOR byte strings intact when a Node caller reuses the input buffer', () => {
        const bytes = Buffer.from('43010203', 'hex');
        const decoded = decodeDeterministicCbor(bytes);
        bytes.fill(0);
        expect(toHex(encodeCbor(decoded))).toBe('43010203');
    });

    for (const [input, canonical, cbor] of vectors) {
        it(`writes ${input}`, () => {
            const value = parseJSON(input);

            expect(canonicalJSON(value)).toBe(canonical);

            if (cbor !== undefined) expect(toHex(deterministicCbor(value))).toBe(cbor.replaceAll(' ', ''));
        });
    }

    it('writes [22000, -0, 79228162514264337593543950335, 1.5e2] held as decimals as integers', () => {
        const value = [
            new Decimal(22000n, 0),
            new Decimal(0n, 0),
            new Decimal(79228162514264337593543950335n, 0),
            Decimal.parse('1.5e2'),
        ];
        expect(canonicalJSON(value)).toBe('[22000,0,79228162514264337593543950335,150]');
        expect(toHex(deterministicCbor(value))).toBe('841955f000c24cffffffffffffffffffffffff1896');
    });

    it('escapes as .NET UnsafeRelaxedJsonEscaping does', () => {
        expect(canonicalJSON('a"b\\c/<>&\'+`')).toBe('"a\\"b\\\\c/<>&\'+`"');
        expect(canonicalJSON('\b\f\n\r\t\u0000\u001F\u007F\u0085')).toBe('"\\b\\f\\n\\r\\t\\u0000\\u001F\\u007F\\u0085"');
        expect(canonicalJSON('   　  ﻿﷐￾')).toBe('"\\u00A0\\u2000\\u202F\\u3000\\u2028\\u2029\\uE000\\uFEFF\\uFDD0\\uFFFE"');
        expect(canonicalJSON('­​‍⁦ä€')).toBe('"­​‍⁦ä€"');
        expect(canonicalJSON('\uD800x')).toBe('"�x"');
    });

    it('refuses what a decimal can not hold, and properties named twice', () => {
        expect(() => parseJSON('1e-30')).toThrow();
        expect(() => parseJSON('1.0000000000000000000000000000000001')).toThrow();
        expect(() => parseJSON('{"a":1,"a":2}')).toThrow();
        expect(() => parseJSON('[1,]')).toThrow();
        expect(parseJSON('{"__proto__":1}')).toEqual(JSON.parse('{"__proto__":1}'));
    });

    it('reads an unpaired surrogate as U+FFFD, as Json.NET does, and keeps a pair', () => {
        // Escaped or not, alone, at the end, or a low one first: U+FFFD.
        expect(parseJSON('"\\uD800x"')).toBe('\uFFFDx');
        expect(parseJSON('"x\\uDC00"')).toBe('x\uFFFD');
        expect(parseJSON('"\\uDC00\\uD800"')).toBe('\uFFFD\uFFFD');
        expect(parseJSON('"\uD800x"')).toBe('\uFFFDx');

        // A pair, escaped, not, or half and half, is the character it encodes.
        expect(parseJSON('"\\uD83D\\uDE00"')).toBe('\u{1F600}');
        expect(parseJSON('"\u{1F600}"')).toBe('\u{1F600}');
        expect(parseJSON('"\\uD83D\uDE00"')).toBe('\u{1F600}');

        // Ordered and compared as U+FFFD, and so carried by deterministic CBOR (D26 to D28 of WWCPPOIConformanceTests).
        expect(canonicalJSON(parseJSON('{"\\uE000":1,"\\uD800":2}'))).toBe('{"\\uE000":1,"\uFFFD":2}');
        expect(() => parseJSON('{"\\uD800":1,"\\uFFFD":2}')).toThrow(
            "Invalid JSON at position 20: the property '\uFFFD' is named twice!",
        );
        expect(() => parseJSON('{"\\uD800":1,"\\uDC00":2}')).toThrow(
            "Invalid JSON at position 20: the property '\uFFFD' is named twice!",
        );
        expect(toHex(deterministicCbor(parseJSON('"\\uD800x"')))).toBe('64efbfbd78');
    });

    it('writes an object built in code ordered by its names as written, an unpaired surrogate as U+FFFD, as Styx', () => {
        // U+FFFD sorts after U+FF61, where D800 would sort before it (Styx 327a9278).
        expect(canonicalJSON({ '\uD800': 1, '｡': 2 })).toBe('{"｡":2,"�":1}');
        expect(canonicalJSON({ '｡': 2, 'a\uDC00': 1 })).toBe('{"a�":1,"｡":2}');
        expect(canonicalJSON({ '\u{1F600}': 1, '｡': 2 })).toBe('{"\\uD83D\\uDE00":1,"｡":2}');

        // Two names written alike are refused, as parseJSON() refuses them.
        expect(() => canonicalJSON({ '\uD800': 1, '\uDC00': 2 })).toThrow(
            "The property '�' is named twice and can not be represented as canonical RFC 8259 JSON.",
        );
        expect(() => canonicalJSON({ '\uD800': 1, '�': 2 })).toThrow(
            "The property '�' is named twice and can not be represented as canonical RFC 8259 JSON.",
        );
        expect(() => canonicalJSON([{ x: { '\uDBFF': 1, '\uDFFF': 2 } }])).toThrow('named twice');
    });
});

describe('Base64 and Base45', () => {
    it('reads canonical Base64 only', () => {
        expect(toHex(fromBase64('AAEC'))).toBe('000102');
        expect(toHex(fromBase64('AA=='))).toBe('00');
        expect(toBase64(Uint8Array.of(1, 2))).toBe('AQI=');
        expect(() => fromBase64('AB==')).toThrow();
        expect(() => fromBase64('AA')).toThrow();
        expect(() => fromBase64('A-B_')).toThrow();
    });

    it('reads and writes Base45 as RFC 9285', () => {
        expect(toBase45(new TextEncoder().encode('AB'))).toBe('BB8');
        expect(toBase45(new TextEncoder().encode('Hello!!'))).toBe('%69 VD92EX0');
        expect(new TextDecoder().decode(fromBase45('QED8WEX0'))).toBe('ietf!');
        expect(() => fromBase45('GGW')).toThrow();
    });
});
