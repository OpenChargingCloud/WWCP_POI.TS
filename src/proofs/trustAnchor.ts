/*
 * Copyright (c) 2014-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of WWCP POI TS <https://github.com/OpenChargingCloud/WWCP_POI.TS>
 *
 * Licensed under the Affero GPL license, Version 3.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.gnu.org/licenses/agpl.html
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import { cbor, decodeDeterministicCbor, encodeCbor, type CborValue } from '../encoding/cbor.ts';
import { fromBase45, fromHex, toBase45, toHex } from '../encoding/text.ts';
import { checkContext, requireArray, requireObject, requireString, CONTEXT_PREFIX } from '../common.ts';
import { get, isObject, type JSONObject, type JSONValue } from '../json/value.ts';
import { POIError, required } from '../errors.ts';
import { hermodURL } from '../network/evTaler.ts';
import { networkIdOfPath, notWellWritten, pathOf, unescaped } from '../network/networkURLs.ts';
import { trimmed } from '../network/versionTexts.ts';

export const TRUST_ANCHOR_CONTEXT = CONTEXT_PREFIX + 'roamingNetwork/trustAnchor/v2';
export const TRUST_ANCHOR_QR_PREFIX = 'WWCP/TA-2:';

/** A multilingual text, e.g. `{"en": "Quality Assurance"}`. */
export type I18NText = Readonly<Record<string, string>>;

/**
 * What a verifier pins of a roaming network (SPECIFICATION.md section 8.6), e.g. from a QR code on the website or in the
 * contract documents of its operator: the URLs below which its proofs are served, the `@id`s of the identity keys of its
 * operator per holder and its `minConsensus`, and its name and description to show. Each entry of `keys` is a holder:
 * the `@id` of its key, or the array of the `@id`s of its keys where it holds several.
 *
 * Only the `@id`s, which of them one holder holds, and `minConsensus` are trusted: a key statement counts the holders as
 * the trust anchor names them, not as it names them itself. The texts to show are those of a verified proof; a verifier
 * warns where the trust anchor names the network otherwise.
 */
export class TrustAnchor {
    private constructor(
        public readonly id: string,
        public readonly urls: readonly string[],
        /** The `@id`s of the identity keys per holder: the keys of each in their order, the holders in the order of their first. */
        public readonly holders: readonly (readonly string[])[],
        public readonly minConsensus: number,
        public readonly name: I18NText,
        public readonly description: I18NText,
    ) {}

    /** The `@id`s of the identity keys of all holders. */
    public get keys(): readonly string[] {
        return this.holders.flat();
    }

    /**
     * Makes a trust anchor, checked as one read would be: each entry of `keys` a holder, the `@id` of its key, or the
     * array of the `@id`s of its keys.
     */
    public static create(
        id: string,
        urls: readonly string[],
        keys: readonly (string | readonly string[])[],
        minConsensus = 1,
        name: I18NText = {},
        description: I18NText = {},
    ): TrustAnchor {
        const holders = orderedHolders(keys);
        const urlNetworkId = checkTrustAnchor(urls, holders, minConsensus);

        if (urlNetworkId !== id)
            throw new POIError(`The trust anchor of the roaming network '${id}' names the URL of '${urlNetworkId}'!`);

        return new TrustAnchor(id, [...urls], holders, minConsensus, { ...name }, { ...description });
    }

    /**
     * Reads a trust anchor as scanned: the text of its QR code, `WWCP/TA-2:` and the Base45 of its deterministic CBOR, or
     * its URL, `https://…/RNs/{RN_Id}?keys=<@id>,<@id>;<@id>&minConsensus=2&alsoAt=<escaped URL>`, the holders separated by
     * commas, the keys of one holder by semicolons.
     */
    public static parse(text: string): TrustAnchor {
        const given = trimmed(text);

        if (given.startsWith(TRUST_ANCHOR_QR_PREFIX)) {
            let bytes: Uint8Array;

            try {
                bytes = fromBase45(given.slice(TRUST_ANCHOR_QR_PREFIX.length));
            } catch (e) {
                throw new POIError(`The QR code of a trust anchor is not Base45: ${e instanceof Error ? e.message : String(e)}`);
            }

            return TrustAnchor.fromCbor(cborOfQRCode(bytes));
        }

        // The QR code of another version is no URL to read the keys from (`RoamingNetworkTrustAnchor.TryParse` of WWCP_POI 07549ac).
        const otherVersion = /^WWCP\/TA-[0-9]+:/.exec(given);

        if (otherVersion !== null)
            throw new POIError(
                `A trust anchor of another version, '${otherVersion[0]}', is not read: its QR code starts with '${TRUST_ANCHOR_QR_PREFIX}'!`,
            );

        if (/^https?:\/\//i.test(given)) return TrustAnchor.fromURL(given);

        throw new POIError(
            `A trust anchor is the text of its QR code, '${TRUST_ANCHOR_QR_PREFIX}' and the Base45 of its CBOR, or its URL!`,
        );
    }

    /** Reads the URL form of a trust anchor. */
    public static fromURL(url: string): TrustAnchor {
        if (/^https?:\/\//i.test(url)) checkWellWritten(url);

        const queryAt = url.search(/[?#]/);
        const networkURL = queryAt < 0 ? url : url.slice(0, queryAt);
        const fragmentAt = url.indexOf('#');
        const query = queryAt < 0 || url[queryAt] !== '?' ? '' : url.slice(queryAt + 1, fragmentAt < 0 ? url.length : fragmentAt);
        const parameters = query
            .split('&')
            .filter(parameter => parameter.length > 0)
            .map(parameter => {
                const at = parameter.indexOf('=');
                return at < 0
                    ? { name: parameter, value: undefined }
                    : { name: parameter.slice(0, at), value: parameter.slice(at + 1) };
            });

        /** The values of the parameters of a name; a parameter without `=` names no value. */
        const valuesOf = (name: string): string[] =>
            parameters.flatMap(parameter => (parameter.name === name && parameter.value !== undefined ? [parameter.value] : []));

        const [keys, ...moreKeys] = valuesOf('keys');
        const [minConsensus, ...moreQuorums] = valuesOf('minConsensus');
        const alsoAt = valuesOf('alsoAt');

        if (keys === undefined || moreKeys.length > 0)
            throw new POIError('A trust anchor names the identity keys once: ?keys=…!');

        if (
            moreQuorums.length > 0 ||
            (minConsensus !== undefined && (!/^[1-9][0-9]{0,2}$/.test(minConsensus) || Number(minConsensus) > 255))
        )
            throw new POIError('A trust anchor names its minConsensus at most once, as a whole number from 1 to 255!');

        const quorum = minConsensus === undefined ? 1 : Number(minConsensus);
        const urls = [networkURL, ...alsoAt.map(furtherURL)];
        const holders = orderedHolders(
            // With a broken escape as written, which names no key.
            (unescaped(keys) ?? keys).split(',').map(holder => holder.split(';')),
        );
        const id = checkTrustAnchor(urls, holders, quorum);

        return new TrustAnchor(id, urls, holders, quorum, {}, {});
    }

    /** Reads the JSON form of a trust anchor. */
    public static fromJSON(value: JSONValue): TrustAnchor {
        const json = requireObject(value, 'A trust anchor');

        checkContext(json, TRUST_ANCHOR_CONTEXT, 'a trust anchor');

        const id = requireString(json, '@id', 'The roaming network of a trust anchor');
        const urls = requireArray(get(json, 'urls'), 'The urls of a trust anchor').map(url => {
            return readURL(typeof url === 'string' ? url : undefined, NO_ABSOLUTE_URL);
        });
        // One entry per holder: the @id of its key, or the array of the @ids of its keys.
        const keys = requireArray(get(json, 'keys'), 'The keys of a trust anchor').map(holder => {
            if (typeof holder === 'string') return holder;
            if (Array.isArray(holder) && holder.length > 0 && holder.every(key => typeof key === 'string')) return holder;
            throw new POIError(
                'A trust anchor names the identity keys of the roaming network operator by their @ids, per holder!',
            );
        });

        // One where it is not given; null is given, and no number.
        const given = get(json, 'minConsensus');
        const minConsensus = given === undefined ? 1 : given;

        if (typeof minConsensus !== 'number' || !Number.isInteger(minConsensus) || minConsensus < 1 || minConsensus > 255)
            throw new POIError('The minConsensus of a trust anchor must be a whole number from 1 to 255!');

        return TrustAnchor.create(id, urls, keys, minConsensus, i18n(get(json, 'name')), i18n(get(json, 'description')));
    }

    /** Reads the CBOR form of a trust anchor, its keys and values those of the JSON one, the `@id`s as their 32 bytes. */
    public static fromCbor(value: CborValue): TrustAnchor {
        if (value.type !== 'map') throw new POIError('The CBOR representation of a trust anchor must be a map!');

        const values = new Map<string, CborValue>();

        for (const [key, item] of value.entries) {
            if (key.type !== 'text')
                throw new POIError('The CBOR representation of a trust anchor must be a map with text keys!');
            if (values.has(key.value))
                throw new POIError(`The CBOR representation of a trust anchor names '${key.value}' twice!`);
            values.set(key.value, item);
        }

        const context = values.get('@context');
        if (context !== undefined && !(context.type === 'text' && context.value === TRUST_ANCHOR_CONTEXT))
            throw new POIError(`The JSON-LD context of a trust anchor must be '${TRUST_ANCHOR_CONTEXT}'!`);

        const id = values.get('@id');
        if (id?.type !== 'text' || trimmed(id.value) === '')
            throw new POIError('A trust anchor names its roaming network by its identification!');

        const urlsCbor = values.get('urls');
        if (urlsCbor?.type !== 'array') throw new POIError(NO_ABSOLUTE_URL);

        const urls = urlsCbor.items.map(url => {
            return readURL(url.type === 'text' ? url.value : undefined, NO_ABSOLUTE_URL);
        });

        // One entry per holder: the thumbprint of its key, or the array of the thumbprints of its keys.
        const keys = values.get('keys');
        if (keys?.type !== 'array')
            throw new POIError('The identity keys of a trust anchor must be an array, one entry per holder!');

        const thumbprint = (key: CborValue): string => {
            if (key.type !== 'bytes' || key.value.length !== 32)
                throw new POIError(
                    'The identity keys of a trust anchor must be their SHA-256 thumbprints, 32 bytes each, per holder!',
                );
            return toHex(key.value);
        };

        const holders = keys.items.map(holder => (holder.type === 'array' ? holder.items.map(thumbprint) : thumbprint(holder)));

        let quorum = 1;
        const minConsensus = values.get('minConsensus');
        if (minConsensus !== undefined) {
            if (minConsensus.type !== 'int' || minConsensus.value < 1n || minConsensus.value > 255n)
                throw new POIError('The minConsensus of a trust anchor must be a whole number from 1 to 255!');
            quorum = Number(minConsensus.value);
        }

        return TrustAnchor.create(
            id.value,
            urls,
            holders,
            quorum,
            i18nOfCbor(values.get('name')),
            i18nOfCbor(values.get('description')),
        );
    }

    /** The JSON form. */
    public toJSON(): JSONObject {
        const json: JSONObject = {
            '@id': this.id,
            '@context': TRUST_ANCHOR_CONTEXT,
            urls: [...this.urls],
            keys: this.holders.map(keys => (keys.length === 1 ? required(keys[0], 'The key of a holder') : [...keys])),
        };

        if (Object.keys(this.name).length > 0) json['name'] = { ...this.name };

        if (Object.keys(this.description).length > 0) json['description'] = { ...this.description };

        if (this.minConsensus > 1) json['minConsensus'] = this.minConsensus;

        return json;
    }

    /** The deterministic CBOR of its keys and values, the `@id`s as their 32 bytes. */
    public toCbor(): Uint8Array {
        const entries: Array<readonly [CborValue, CborValue]> = [
            [cbor.text('@id'), cbor.text(this.id)],
            [cbor.text('@context'), cbor.text(TRUST_ANCHOR_CONTEXT)],
            [cbor.text('urls'), cbor.array(this.urls.map(url => cbor.text(url)))],
            [
                cbor.text('keys'),
                cbor.array(
                    this.holders.map(keys =>
                        keys.length === 1
                            ? cbor.bytes(fromHex(required(keys[0], 'The key of a holder'), true))
                            : cbor.array(keys.map(key => cbor.bytes(fromHex(key, true)))),
                    ),
                ),
            ],
        ];

        if (Object.keys(this.name).length > 0)
            entries.push([
                cbor.text('name'),
                cbor.map(Object.entries(this.name).map(([language, text]) => [cbor.text(language), cbor.text(text)] as const)),
            ]);

        if (Object.keys(this.description).length > 0)
            entries.push([
                cbor.text('description'),
                cbor.map(
                    Object.entries(this.description).map(([language, text]) => [cbor.text(language), cbor.text(text)] as const),
                ),
            ]);

        if (this.minConsensus > 1) entries.push([cbor.text('minConsensus'), cbor.int(BigInt(this.minConsensus))]);

        return encodeCbor(cbor.map(entries));
    }

    /** The text of its QR code. */
    public toQRCode(): string {
        return TRUST_ANCHOR_QR_PREFIX + toBase45(this.toCbor());
    }

    /** Its URL form, without name and description. */
    public toURL(): string {
        return (
            `${this.urls[0]}?keys=${this.holders.map(keys => keys.join(';')).join(',')}` +
            (this.minConsensus > 1 ? `&minConsensus=${this.minConsensus}` : '') +
            this.urls
                .slice(1)
                .map(url => `&alsoAt=${encodeURIComponent(url)}`)
                .join('')
        );
    }
}

/** The CBOR of a QR code: deterministic, as one trust anchor has one QR code. */
function cborOfQRCode(bytes: Uint8Array): CborValue {
    try {
        return decodeDeterministicCbor(bytes);
    } catch (e) {
        throw new POIError(
            `The QR code of a trust anchor is no deterministic CBOR: ${e instanceof Error ? e.message : String(e)}`,
            {
                cause: e,
            },
        );
    }
}

function i18n(value: JSONValue | undefined): I18NText {
    if (value === undefined) return {};

    if (!isObject(value) || Object.values(value).some(text => typeof text !== 'string'))
        throw new POIError('The name and the description of a trust anchor are multilingual texts!');

    return value as Record<string, string>;
}

function i18nOfCbor(value: CborValue | undefined): I18NText {
    if (value === undefined) return {};

    if (value.type !== 'map' || value.entries.some(([language, text]) => language.type !== 'text' || text.type !== 'text'))
        throw new POIError('The name and the description of a trust anchor are multilingual texts!');

    return Object.fromEntries(
        value.entries.map(([language, text]) => [(language as { value: string }).value, (text as { value: string }).value]),
    );
}

/** Refuses a URL not written as every verifier reads it (`IsWellWritten`), also one naming user information. */
function checkWellWritten(url: string): void {
    const refusal = notWellWritten(url, 'of a trust anchor');

    if (refusal !== undefined) throw new POIError(refusal);
}

/** A URL a trust anchor names, as written: neither trimmed nor, without a scheme, taken for one of https (`TryReadURL`). */
function readURL(url: string | undefined, noURL: string): string {
    if (url?.includes('://') !== true) throw new POIError(noURL);

    checkWellWritten(url);

    if (hermodURL(url) === undefined) throw new POIError(noURL);

    return url;
}

const NO_ABSOLUTE_URL = 'A trust anchor names the absolute URLs of its roaming network!';

/** A further URL of the URL form of a trust anchor, as its query holds it. */
function furtherURL(value: string): string {
    const url = unescaped(value);

    return readURL(url, `A further URL of a trust anchor, '${url ?? value}', is no URL!`);
}

/** The keys per holder, ordered: the keys of each in their order, the holders in the order of their first keys. */
function orderedHolders(keys: readonly (string | readonly string[])[]): string[][] {
    return keys
        .map(holder => (typeof holder === 'string' ? [holder] : [...holder]).sort(ordinal))
        .sort((left, right) => ordinal(left[0] ?? '', right[0] ?? ''));
}

const ordinal = (left: string, right: string): number => (left < right ? -1 : left > right ? 1 : 0);

/**
 * Checks URLs, keys and quorum of a trust anchor as `TryCheck` of the C# implementation, and returns the roaming network
 * the URLs name: at least one URL, each once, http or https, written as every verifier reads it, each the one of the same
 * roaming network, `~/RNs/{RN_Id}`, compared as written, without user information and a query; at least one key `@id` of
 * 64 lowercase hexadecimal digits, each once, every holder with at least one; `minConsensus` from 1 to the number of holders.
 */
function checkTrustAnchor(urls: readonly string[], holders: readonly (readonly string[])[], minConsensus: number): string {
    if (urls.length === 0) throw new POIError('A trust anchor names at least one URL of its roaming network!');

    if (new Set(urls).size !== urls.length) throw new POIError('A trust anchor names each URL of its roaming network once!');

    let networkId: string | undefined;

    const notOfNetwork = (url: string): POIError =>
        new POIError(`The URL '${url}' of a trust anchor is not the one of a roaming network, ~/RNs/{RN_Id}, without a query!`);

    for (const url of urls) {
        if (!/^https?:\/\//i.test(url)) throw new POIError(`The URL '${url}' of a trust anchor is no http or https URL!`);

        checkWellWritten(url);

        const urlNetworkId = /[?#]/.test(url) ? undefined : networkIdOfPath(pathOf(url).replace(/\/+$/, ''));

        if (urlNetworkId === undefined) throw notOfNetwork(url);

        if (networkId === undefined) networkId = urlNetworkId;
        else if (urlNetworkId !== networkId)
            throw new POIError(`The URLs of a trust anchor name one roaming network, not '${networkId}' and '${urlNetworkId}'!`);
    }

    // An identification has no white space around it.
    if (networkId !== undefined && (networkId === '' || trimmed(networkId) !== networkId)) throw notOfNetwork(urls[0] ?? '');

    const keys = holders.flat();

    if (
        keys.length === 0 ||
        holders.some(holder => holder.length === 0) ||
        keys.some(key => !/^[0-9a-f]{64}$/.test(key)) ||
        new Set(keys).size !== keys.length
    )
        throw new POIError(
            'A trust anchor names at least one identity key by its @id, 64 lowercase hexadecimal digits, each once, and every holder with at least one!',
        );

    if (minConsensus < 1 || minConsensus > holders.length)
        throw new POIError(
            `The minConsensus ${minConsensus} of a trust anchor needs identity keys of as many holders, not of ${holders.length}!`,
        );

    return required(networkId, 'A trust anchor names at least one URL of its roaming network!');
}
