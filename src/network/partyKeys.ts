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

import { get, isArray, isObject, type JSONObject } from '../json/value.ts';
import { ordinal } from '../json/canonical.ts';
import { compactJSON } from '../qidigital/json.ts';
import { onlyProperties, withArticle } from '../common.ts';
import { POIPublicKey } from '../keys.ts';
import { POIError } from '../errors.ts';

// The keys of the parties of a roaming network and of its operator, read as WWCP_POI3 reads them wherever it reads a party
// (POIPartyKeys.TryParse, then POIPartyKeys.Check in the constructor of the party), in its words: every key as
// POIPublicKey.TryParse reads it, none twice, none both a signing and an identity key, no identity key naming usages. What
// WWCP_POI3 takes and writes otherwise is refused, as the content holds a key only as it writes it: a property of a key
// it does not read, here; keys in another order than that of their identifications, none of a kind given as an empty
// list, and a key naming a JSON-LD context, embedded in its party, with the content (`notWrittenAsHeld`).

/** What a key names, as POIPublicKey.TryParse reads it; WWCP_POI3 takes another property and leaves it out. */
export const KEY_PROPERTIES: readonly string[] = ['@id', '@context', 'key', 'notBefore', 'notAfter', 'holder', 'usages'];

/** Refuses a roaming network operator naming `signingKeys`, whatever they are: its certificates name them (4.1, 8.6). */
export function refuseOperatorSigningKeys(operator: JSONObject): void {
    if (get(operator, 'signingKeys') !== undefined)
        throw new POIError('The signing keys of a roaming network operator are those of its signingKeyCertificates!');
}

/** The keys of a party. */
export interface PartyKeys {
    readonly signingKeys: readonly POIPublicKey[];
    readonly identityKeys: readonly POIPublicKey[];
}

/** The keys of one kind as POIJSON.TryParseObjects reads them, each as POIPublicKey.TryParse reads it, naming nothing else. */
function keysOf(party: JSONObject, property: string, description: string): POIPublicKey[] {
    const value = get(party, property);

    if (value === undefined) return [];

    if (!isArray(value)) throw new POIError(`The ${description} must be a JSON array!`);

    return value.map(item => {
        if (!isObject(item)) throw new POIError(`Invalid ${description} '${compactJSON(item)}'!`);

        try {
            const key = POIPublicKey.parse(item);
            onlyProperties(item, KEY_PROPERTIES, `The public key '${key.id}'`);
            return key;
        } catch (e) {
            throw new POIError(`Invalid ${description} '${compactJSON(item)}': ${e instanceof Error ? e.message : String(e)}`);
        }
    });
}

/** Reads the keys of the given party as `POIPartyKeys.TryParse` does: each key it does not read refused, in its words. */
export function readPartyKeys(party: JSONObject): PartyKeys | string {
    try {
        return {
            signingKeys: keysOf(party, 'signingKeys', 'signing key'),
            identityKeys: keysOf(party, 'identityKeys', 'identity key'),
        };
    } catch (e) {
        if (e instanceof POIError) return e.message;
        throw e;
    }
}

/**
 * The error of the given keys of the given party, e.g. "the charging station operator 'DE*GEF'", as the constructor of the
 * party refuses them (`POIPartyKeys.Check`): a key given twice, a key both a signing and an identity key, an identity key
 * naming usages.
 */
export function checkPartyKeys(keys: PartyKeys, name: string, signingKeyUsages?: ReadonlySet<string>): string | undefined {
    // POIPublicKey.Ordered: without one given twice, in the order of their identifications.
    for (const [list, description] of [
        [keys.signingKeys, 'signing key'],
        [keys.identityKeys, 'identity key'],
    ] as const) {
        const ids = list.map(key => key.id);
        if (new Set(ids).size !== ids.length) return `${withArticle(`${description} of ${name}`)} must not be given twice!`;
    }

    const signingIds = keys.signingKeys.map(key => key.id).sort(ordinal);
    const identities = [...keys.identityKeys].sort((a, b) => ordinal(a.id, b.id));

    const both = signingIds.find(id => keys.identityKeys.some(key => key.id === id));
    if (both !== undefined) return `The key '${both}' of ${name} must not be both a signing and an identity key!`;

    // Usages restrict what a signing key signs; an identity key signs changes of keys only.
    const withUsages = identities.find(key => key.usages.length > 0);
    if (withUsages !== undefined)
        return `The identity key '${withUsages.id}' of ${name} names no usages: they are of signing keys!`;

    // A signing key names only the usages its party may name: those given, a calibration laboratory's; every one but
    // 'calibrationCertificates' otherwise (SPECIFICATION.md 4.1, POIPartyKeys.Check).
    for (const key of [...keys.signingKeys].sort((a, b) => ordinal(a.id, b.id)))
        for (const usage of key.usages)
            if (signingKeyUsages !== undefined ? !signingKeyUsages.has(usage) : usage === 'calibrationCertificates')
                return `The signing key '${key.id}' of ${name} may not name the usage '${usage}'!`;

    return undefined;
}

/**
 * Reads the keys of the given party, e.g. "the charging station operator 'DE*GEF'", of the given kind, e.g. "a charging
 * station operator", and refuses them as WWCP_POI3 does, in its words: a key it does not read; then, as the constructor of
 * the party does, a key given twice, a key both a signing and an identity key, an identity key naming usages.
 */
export function partyKeysOf(party: JSONObject, name: string, kind: string): PartyKeys {
    const keys = readPartyKeys(party);

    if (typeof keys === 'string') throw new POIError(keys);

    const error = checkPartyKeys(keys, name);

    if (error !== undefined) throw new POIError(`The given JSON representation of ${kind} is invalid: ${error}`);

    return keys;
}
