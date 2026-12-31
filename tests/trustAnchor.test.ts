import { describe, expect, it } from 'vitest';

import { cbor, decodeDeterministicCbor, encodeCbor, type CborValue } from '../src/encoding/cbor.ts';
import { toBase45 } from '../src/encoding/text.ts';
import { POIError } from '../src/errors.ts';
import { parseJSONObject } from '../src/json/parse.ts';
import type { JSONObject, JSONValue } from '../src/json/value.ts';
import { TRUST_ANCHOR_CONTEXT, TRUST_ANCHOR_QR_PREFIX, TrustAnchor } from '../src/proofs/trustAnchor.ts';

const KEY = 'a'.repeat(64);

describe('The URLs of a trust anchor (SPECIFICATION.md 8.6, A_trust_anchor_names_its_URLs_as_every_verifier_reads_them of WWCP_POI3)', () => {
    const good = TrustAnchor.create('rn1', ['https://mirror.example/RNs/rn1'], [KEY]);
    /** What is said of the given URL as a further one of the trust anchor in each of its forms: its URLs, or a reason. */
    const forms = (url: string): Record<string, readonly string[] | string> => {
        const map = decodeDeterministicCbor(good.toCbor());
        if (map.type !== 'map') throw new Error('A trust anchor is a map');
        const further = cbor.map(
            map.entries.map(([key, value]): readonly [CborValue, CborValue] => [
                key,
                key.type === 'text' && key.value === 'urls' && value.type === 'array'
                    ? cbor.array([...value.items, cbor.text(url)])
                    : value,
            ]),
        );

        const tried = (read: () => TrustAnchor): readonly string[] | string => {
            try {
                return read().urls;
            } catch (e) {
                return e instanceof Error ? e.message : String(e);
            }
        };

        return {
            JSON: tried(() => TrustAnchor.fromJSON({ ...good.toJSON(), urls: [...good.urls, url] })),
            CBOR: tried(() => TrustAnchor.fromCbor(further)),
            QRCode: tried(() => TrustAnchor.parse(TRUST_ANCHOR_QR_PREFIX + toBase45(encodeCbor(further)))),
            alsoAt: tried(() => TrustAnchor.parse(`${good.toURL()}&alsoAt=${encodeURIComponent(url)}`)),
            create: tried(() => TrustAnchor.create(good.id, [...good.urls, url], [KEY])),
        };
    };

    const FORMS = ['JSON', 'CBOR', 'QRCode', 'alsoAt', 'create'];
    const each = <T>(value: T): Record<string, T> => Object.fromEntries(FORMS.map(form => [form, value]));

    /** Expects the URLs of the given hosts to be refused in every form. */
    const expectRefused = (refusal: (url: string) => string, hosts: readonly string[]): void => {
        for (const host of hosts) {
            const url = `https://${host}/RNs/rn1`;
            expect(forms(url), JSON.stringify(host)).toEqual(each(refusal(url)));
            // As the preferred URL the text names the keys as well, and is refused before them.
            expect(() => TrustAnchor.parse(`${url}?keys=${KEY}`)).toThrow(refusal(`${url}?keys=${KEY}`));
            expect(() => TrustAnchor.parse(url)).toThrow(refusal(url));
        }
    };

    it('takes hosts in ASCII, an internationalized one in Punycode, also with other characters beside the host', () => {
        for (const host of [
            'hub.example',
            'hub.example.',
            'xn--bcher-kva.example',
            'XN--Bcher-KVA.example:8443',
            'hub.example:1',
            'hub.example:65535',
            '127.0.0.1',
            '0.0.0.0',
            '255.255.255.255',
            '192.0.2.10:8443',
            // Names: their last label is no number.
            '1.example',
            '192.0.2.01.example',
            'mirror.1a',
            'mirror.0xg',
            'mirror.x0',
            '0x.example',
            // An IPv4 address within an IPv6 one is one of its groups.
            '[::ffff:192.0.2.1]',
            '[::FFFF:0.0.0.0]:8443',
            '[64:ff9b::255.255.255.255]',
            '[::1.2.3.4]',
            '[2001:db8::1]',
            '[2001:db8::1]:8443',
            'hub.example/bücher',
            'hub.example/b%C3%BCcher',
            'hub.example/a%20b%5C',
        ]) {
            const url = `https://${host}/RNs/rn1`;
            expect(forms(url), host).toEqual(each([...good.urls, url]));
            expect(TrustAnchor.parse(`${url}?keys=${KEY}`).urls).toEqual([url]);
        }
    });

    it('refuses a host not in ASCII or percent-encoded in each form of a trust anchor, in the words of WWCP_POI3', () => {
        expectRefused(
            url =>
                `The host of the URL '${url}' of a trust anchor must be written in ASCII, an internationalized one in Punycode, 'xn--…'!`,
            [
                'bücher.example',
                'BÜCHER.example:8443',
                'straße.example',
                'b%C3%BCcher.example',
                '%68ub.example',
                '\u212Aub.example',
                'hub\u3002example',
            ],
        );
    });

    it('refuses user information in each form of a trust anchor, before the host and behind other characters', () => {
        expectRefused(
            url => `The URL '${url}' of a trust anchor must not name user information!`,
            [
                'user@mirror.example',
                'user:password@mirror.example',
                '@mirror.example',
                // Whoever reads it takes the first host for the one asked.
                'hub.example@mirror.example',
                'hub.example%2F@mirror.example:8443',
                'a@b@mirror.example',
                'user@\u212Aub.example',
                'user@hub.example:0',
            ],
        );
        expectRefused(
            url => `The URL '${url}' of a trust anchor must not contain white space, control characters or a backslash!`,
            ['mirror.example\\@hub.example', 'us er@hub.example'],
        );

        // Behind the host an @ is one of the path.
        const url = 'https://hub.example/@poi/RNs/rn1';
        expect(forms(url)).toEqual(each([...good.urls, url]));
    });

    it('refuses a URL without a valid host or with no port from 1 to 65535 in each form of a trust anchor', () => {
        expectRefused(
            url => `The URL '${url}' of a trust anchor must name a valid host and, if any, a port from 1 to 65535!`,
            [
                '[fe80::1%25eth0]',
                'hub..example',
                '.hub.example',
                'hub.example..',
                'a_b.example',
                '-a.example',
                '',
                '2001:db8::1',
                '[2001:db8::1',
                '[2001:db8::1]x',
                'hub.example:',
                'hub.example:0',
                'hub.example:08443',
                'hub.example:65536',
                'hub.example:99999',
                'hub.example:+80',
                'hub.example:8a',
            ],
        );
    });

    it('refuses a host whose last label is a number and which is no IPv4 address in each form of a trust anchor', () => {
        expectRefused(
            url => `The URL '${url}' of a trust anchor must name a valid host and, if any, a port from 1 to 65535!`,
            [
                '256.1.1.1',
                '192.0.2.256',
                '256.1.1.1.',
                '192.0.2.01',
                '192.0.2.010:8443',
                '00.0.0.0',
                '192.0.2',
                '192.0.2.1.5',
                '3221225985',
                '0xc0000201',
                '192.0.2.0x1',
                '192.0.2.0X1',
                '0xC0.0.2.1',
                'mirror.1',
                // Read as 0 by the WHATWG URL standard.
                '0x',
                '0X.',
                'mirror.0x',
                'mirror.0X.:8443',
                '192.0.2.0x',
            ],
        );
    });

    it('refuses an IPv6 address ending in an IPv4 address written otherwise in each form of a trust anchor', () => {
        expectRefused(
            url => `The URL '${url}' of a trust anchor must name a valid host and, if any, a port from 1 to 65535!`,
            [
                '[::ffff:192.0.2.01]',
                '[::ffff:192.0.2.010]:8443',
                '[::ffff:00.0.0.0]',
                '[::ffff:192.0.2.256]',
                '[::ffff:192.0.2]',
                '[::ffff:192.0.2.1.]',
                '[::ffff:192.0.2.0x1]',
                // Another one before it.
                '[1.2.3.4::1.2.3.4]',
                '[::192.0.2.1:192.0.2.1]',
                '[1.2.3.4::1]',
                '[1.2.3.4]',
            ],
        );
    });

    it('refuses white space, control characters and a backslash anywhere in a URL in each form of a trust anchor', () => {
        expectRefused(
            url => `The URL '${url}' of a trust anchor must not contain white space, control characters or a backslash!`,
            [
                'hub.example/a b',
                'hub.example/a\tb',
                'hub.example/a\nb',
                'hub.example/a\u0001b',
                'hub.example/a\u007Fb',
                'hub.example/a\u0085b',
                'hub.example/a\u00A0b',
                'hub.example/a\u2003b',
                'hub.example/a\uFEFFb',
                'hub.example/a\\b',
                'hub.example\\a',
                'hub.example: 80',
                'hub .example',
            ],
        );
    });

    it('takes no URL without its scheme for one of https, nor one with white space around it', () => {
        for (const [url, refusal] of [
            ['hub.example/RNs/rn1', 'A trust anchor names the absolute URLs of its roaming network!'],
            ['/RNs/rn1', 'A trust anchor names the absolute URLs of its roaming network!'],
            ['https:/hub.example/RNs/rn1', 'A trust anchor names the absolute URLs of its roaming network!'],
            ['ftp://hub.example/RNs/rn1', "The URL 'ftp://hub.example/RNs/rn1' of a trust anchor is no http or https URL!"],
            [
                ' https://hub.example/RNs/rn1',
                "The URL ' https://hub.example/RNs/rn1' of a trust anchor must not contain white space, control characters or a backslash!",
            ],
            [
                'https://hub.example/RNs/rn1\n',
                "The URL 'https://hub.example/RNs/rn1\n' of a trust anchor must not contain white space, control characters or a backslash!",
            ],
        ] as const) {
            const { JSON: json, CBOR: map } = forms(url);
            expect([json, map], url).toEqual([refusal, refusal]);
        }
        // Around the text scanned it is no part of the URL.
        expect(TrustAnchor.parse(` ${good.toURL()}\n`).urls).toEqual(good.urls);
    });
});

describe('The roaming network of a trust anchor (SPECIFICATION.md 8.6)', () => {
    const notOf = (url: string): string =>
        `The URL '${url}' of a trust anchor is not the one of a roaming network, ~/RNs/{RN_Id}, without a query!`;
    const outcome = (read: () => TrustAnchor): string => {
        try {
            return `taken as ${read().id}`;
        } catch (e) {
            return e instanceof POIError ? e.message : String(e);
        }
    };
    const JSON_OF = (id: JSONValue, urls: readonly string[], more: JSONObject = {}): JSONObject => ({
        '@id': id,
        '@context': TRUST_ANCHOR_CONTEXT,
        urls: [...urls],
        keys: [KEY],
        ...more,
    });

    it('is written alike in its @id and in each URL, compared as written, the escapes of a URL read', () => {
        const HUB = 'https://hub.example/RNs/';

        for (const [id, inURL, inFurtherURL, refusal] of [
            ['rn1', 'rn1', 'rn1', undefined],
            ['rn1', '%72n1', 'rn1', undefined],
            ['RN1', 'RN1', 'RN1', undefined],
            ['r\u00FC', 'r%C3%BC', 'r%c3%bc', undefined],
            ['\u{1F50C}', '\u{1F50C}', '%F0%9F%94%8C', undefined],
            ['RN1', 'rn1', 'rn1', "The trust anchor of the roaming network 'RN1' names the URL of 'rn1'!"],
            [' rn1 ', 'rn1', 'rn1', "The trust anchor of the roaming network ' rn1 ' names the URL of 'rn1'!"],
            ['rn1', 'rn1', 'RN1', "The URLs of a trust anchor name one roaming network, not 'rn1' and 'RN1'!"],
            ['rn1', 'rn1', 'rn1%20', "The URLs of a trust anchor name one roaming network, not 'rn1' and 'rn1 '!"],
            ['rn1', 'rn1%20', 'rn1%20', notOf(`${HUB}rn1%20`)],
            ['rn1 ', 'rn1%20', 'rn1%20', notOf(`${HUB}rn1%20`)],
            ['rn%1', 'rn%1', 'rn%1', notOf(`${HUB}rn%1`)],
            ['rn%FF', 'rn%FF', 'rn%FF', notOf(`${HUB}rn%FF`)],
        ] as const) {
            const urls = [`${HUB}${inURL}`, `https://mirror.example/RNs/${inFurtherURL}`];
            const map = cbor.map([
                [cbor.text('@id'), cbor.text(id)],
                [cbor.text('urls'), cbor.array(urls.map(url => cbor.text(url)))],
                [cbor.text('keys'), cbor.array([cbor.bytes(new Uint8Array(32).fill(0xaa))])],
            ]);
            const expected = refusal ?? `taken as ${id}`;

            expect(
                outcome(() => TrustAnchor.fromJSON(JSON_OF(id, urls))),
                `${id} ${inURL} ${inFurtherURL}`,
            ).toBe(expected);
            expect(
                outcome(() => TrustAnchor.parse(TRUST_ANCHOR_QR_PREFIX + toBase45(encodeCbor(map)))),
                `${id} ${inURL} ${inFurtherURL}`,
            ).toBe(expected);
        }
    });

    it('is a text, and so are its name and description', () => {
        const urls = ['https://hub.example/RNs/1'];

        expect(outcome(() => TrustAnchor.fromJSON(JSON_OF('1', urls, { name: { en: 'One' } })))).toBe('taken as 1');

        for (const id of [1, true, {}])
            expect(outcome(() => TrustAnchor.fromJSON(JSON_OF(id, urls)))).toBe(
                'The roaming network of a trust anchor must be a text!',
            );

        for (const property of ['name', 'description'])
            for (const text of [1, true, null, {}])
                expect(outcome(() => TrustAnchor.fromJSON(JSON_OF('1', urls, { [property]: { de: 'Eins', en: text } })))).toBe(
                    'The name and the description of a trust anchor are multilingual texts!',
                );
    });

    it('has one QR code, of deterministic CBOR', () => {
        const anchor = TrustAnchor.create('rn1', ['https://hub.example/RNs/rn1'], [KEY, 'b'.repeat(64)], 2);
        const bytes = anchor.toCbor();
        const map = decodeDeterministicCbor(bytes);
        if (map.type !== 'map') throw new Error('A trust anchor is a map');

        expect(TrustAnchor.parse(anchor.toQRCode()).toQRCode()).toBe(anchor.toQRCode());

        // Its minConsensus, the last value: 2 as 0x02, or as 0x1802. Then the same map, its entries the other way round.
        expect(bytes.at(-1)).toBe(2);
        const longer = Uint8Array.from([...bytes.slice(0, -1), 0x18, 0x02]);
        const otherOrder = Uint8Array.from([
            ...bytes.slice(0, 1),
            ...[...map.entries].reverse().flatMap(([key, value]) => [...encodeCbor(key), ...encodeCbor(value)]),
        ]);

        expect(otherOrder).toHaveLength(bytes.length);
        for (const written of [longer, otherOrder])
            expect(outcome(() => TrustAnchor.parse(TRUST_ANCHOR_QR_PREFIX + toBase45(written)))).toMatch(
                /^The QR code of a trust anchor is no deterministic CBOR: /u,
            );
    });
});

describe('The minConsensus of a trust anchor in JSON (SPECIFICATION.md 8.6)', () => {
    const [first, second] = ['a'.repeat(64), 'b'.repeat(64)];
    const read = (minConsensus: string): number =>
        TrustAnchor.fromJSON(
            parseJSONObject(
                `{"@id":"rn1","@context":"${TRUST_ANCHOR_CONTEXT}","urls":["https://hub.example/RNs/rn1"],"keys":["${first}","${second}"]${minConsensus}}`,
            ),
        ).minConsensus;

    it('is 1 where it is not given, and otherwise the number given', () => {
        expect(read('')).toBe(1);
        expect(read(',"minConsensus":1')).toBe(1);
        expect(read(',"minConsensus":2')).toBe(2);
    });

    it('is refused where it is given as null or as no whole number from 1 to 255, never read as 1', () => {
        for (const given of ['null', '0', '256', '-1', '1.5', '1.0', '"1"', 'true', '[]', '{}'])
            expect(() => read(`,"minConsensus":${given}`), given).toThrow(
                'The minConsensus of a trust anchor must be a whole number from 1 to 255!',
            );
    });
});

describe('The percent-encoding in a trust anchor (SPECIFICATION.md 8.6)', () => {
    const HUB = 'https://hub.example/RNs/';
    const MIRROR = encodeURIComponent('https://mirror.example/RNs/rn%20ü');

    const refusal = (read: () => TrustAnchor): unknown => {
        try {
            return read().toJSON();
        } catch (e) {
            return e;
        }
    };

    it('is read where it is whole, in the roaming network, the keys and the further URLs', () => {
        const anchor = TrustAnchor.parse(`${HUB}rn%20%C3%BC?keys=${KEY}%2C${'b'.repeat(64)}&alsoAt=${MIRROR}`);

        expect(anchor.id).toBe('rn ü');
        expect(anchor.toJSON()['keys']).toEqual([KEY, 'b'.repeat(64)]);
        expect(anchor.urls).toEqual([`${HUB}rn%20%C3%BC`, 'https://mirror.example/RNs/rn%20ü']);
    });

    it('is refused with a reason where an escape is broken or no UTF-8, wherever it is', () => {
        for (const broken of ['%', '%1', '%zz', '%FF', '%C3']) {
            const url = `${HUB}rn${broken}`;
            const notOfNetwork = new POIError(
                `The URL '${url}' of a trust anchor is not the one of a roaming network, ~/RNs/{RN_Id}, without a query!`,
            );

            expect(
                refusal(() => TrustAnchor.parse(`${url}?keys=${KEY}`)),
                broken,
            ).toEqual(notOfNetwork);
            expect(
                refusal(() => TrustAnchor.create(`rn${broken}`, [url], [KEY])),
                broken,
            ).toEqual(notOfNetwork);
            expect(
                refusal(() =>
                    TrustAnchor.fromJSON({ '@id': `rn${broken}`, '@context': TRUST_ANCHOR_CONTEXT, urls: [url], keys: [KEY] }),
                ),
                broken,
            ).toEqual(notOfNetwork);

            expect(
                refusal(() => TrustAnchor.parse(`${HUB}rn1?keys=${KEY}${broken}`)),
                broken,
            ).toEqual(
                new POIError(
                    'A trust anchor names at least one identity key by its @id, 64 lowercase hexadecimal digits, each once, and every holder with at least one!',
                ),
            );

            const further = `https%3A%2F%2Fmirror.example%2Fa${broken}%2FRNs%2Frn1`;
            expect(
                refusal(() => TrustAnchor.parse(`${HUB}rn1?keys=${KEY}&alsoAt=${further}`)),
                broken,
            ).toEqual(new POIError(`A further URL of a trust anchor, '${further}', is no URL!`));
        }
    });
});
