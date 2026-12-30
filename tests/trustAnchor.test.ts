import { describe, expect, it } from 'vitest';

import { cbor, decodeDeterministicCbor, encodeCbor, type CborValue } from '../src/encoding/cbor.ts';
import { toBase45 } from '../src/encoding/text.ts';
import { POIError } from '../src/errors.ts';
import { parseJSONObject } from '../src/json/parse.ts';
import { TRUST_ANCHOR_CONTEXT, TRUST_ANCHOR_QR_PREFIX, TrustAnchor } from '../src/proofs/trustAnchor.ts';

const KEY = 'a'.repeat(64);

describe('The hosts of a trust anchor (SPECIFICATION.md 8.6, A_trust_anchor_names_its_hosts_in_ASCII of WWCP_POI3)', () => {
    const good = TrustAnchor.create('rn1', ['https://mirror.example/RNs/rn1'], [KEY]);
    const refused = (url: string): string =>
        `The host of the URL '${url}' of a trust anchor must be written in ASCII, an internationalized one in Punycode, 'xn--…'!`;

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

    it('takes hosts in ASCII, an internationalized one in Punycode, also with other characters beside the host', () => {
        for (const host of [
            'hub.example',
            'xn--bcher-kva.example',
            'XN--Bcher-KVA.example:8443',
            '127.0.0.1',
            '[2001:db8::1]:8443',
            '[fe80::1%25eth0]',
            'hub.example/bücher',
            'hub.example/b%C3%BCcher',
        ]) {
            const url = `https://${host}/RNs/rn1`;
            expect(forms(url), host).toEqual(each([...good.urls, url]));
            expect(TrustAnchor.parse(`${url}?keys=${KEY}`).urls).toEqual([url]);
        }
    });

    it('refuses a host not in ASCII or percent-encoded in each form of a trust anchor, in the words of WWCP_POI3', () => {
        for (const host of [
            'bücher.example',
            'BÜCHER.example:8443',
            'straße.example',
            'b%C3%BCcher.example',
            '%68ub.example',
            '\u212Aub.example',
            'user@\u212Aub.example',
            'hub\u3002example',
        ]) {
            const url = `https://${host}/RNs/rn1`;
            expect(forms(url), host).toEqual(each(refused(url)));
            // As the preferred URL the text names the keys as well, and is refused before them.
            expect(() => TrustAnchor.parse(`${url}?keys=${KEY}`)).toThrow(refused(`${url}?keys=${KEY}`));
            expect(() => TrustAnchor.parse(url)).toThrow(refused(url));
        }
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
