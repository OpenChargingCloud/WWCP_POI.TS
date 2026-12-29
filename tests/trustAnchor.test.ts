import { describe, expect, it } from 'vitest';

import { cbor, decodeDeterministicCbor, encodeCbor, type CborValue } from '../src/encoding/cbor.ts';
import { toBase45 } from '../src/encoding/text.ts';
import { TRUST_ANCHOR_QR_PREFIX, TrustAnchor } from '../src/proofs/trustAnchor.ts';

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
