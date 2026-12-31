/*
 * Copyright (c) 2014-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

import { isURLHost } from './evTaler.ts';
import { trimmed } from './versionTexts.ts';

// The URLs of a roaming network, as the roaming network itself and its trust anchor name them (SPECIFICATION.md, sections 2
// and 8.6; `POINetworkURLs` of WWCP_POI3).

/**
 * Why the given absolute URL is not written as every verifier reads it, undefined when it is (`IsWellWritten`): without
 * white space, control characters and `\`, and without user information, its host in ASCII and not percent-encoded, an
 * internationalized one in Punycode, "xn--…", and its port, if any, one from 1 to 65535. So everybody asks the same host,
 * without a mapping of its own from the texts that look like it, and nobody takes the user of
 * `https://hub.example@evil.example/…` for the host asked.
 *
 * @param of Whose URL it is, for the error.
 */
export function notWellWritten(url: string, of: string): string | undefined {
    // White space of Unicode, U+FEFF included; U+0085 is no white space to JavaScript, but a control character.
    // eslint-disable-next-line no-control-regex
    if (/[\s\0-\x1f\x7f-\x9f\\]/u.test(url))
        return `The URL '${url}' ${of} must not contain white space, control characters or a backslash!`;

    const [hostPort = ''] = url.slice(url.indexOf('://') + 3).split(/[/?#]/u, 1);

    if (hostPort.includes('@')) return `The URL '${url}' ${of} must not name user information!`;

    if (/[^\0-\x7f]/u.test(hostPort) || (hostPort.includes('%') && !hostPort.startsWith('[')))
        return `The host of the URL '${url}' ${of} must be written in ASCII, an internationalized one in Punycode, 'xn--…'!`;

    // The first ":" behind an IPv6 address in brackets, or else the first one. The zone of such an address, "%25…", is one
    // of this machine alone.
    const portAt = hostPort.indexOf(':', Math.max(0, hostPort.lastIndexOf(']')));
    const port = portAt < 0 ? undefined : hostPort.slice(portAt + 1);

    if (
        hostPort.includes('%') ||
        !isURLHost(port === undefined ? hostPort : hostPort.slice(0, portAt)) ||
        (port !== undefined && (!/^[1-9][0-9]{0,4}$/u.test(port) || Number(port) > 65535))
    )
        return `The URL '${url}' ${of} must name a valid host and, if any, a port from 1 to 65535!`;

    return undefined;
}

/**
 * The given text without its percent-encoding, or undefined where an escape of it is broken or no UTF-8 (`Unescape`), also
 * where an unpaired surrogate stands beside an escape.
 */
export function unescaped(text: string): string | undefined {
    if (!text.includes('%')) return text;
    if (/\p{Surrogate}/u.test(text)) return undefined;

    try {
        return decodeURIComponent(text);
    } catch {
        return undefined;
    }
}

/** The path of an absolute URL as Hermod reads it: without the query and the fragment, '/' for none, two slashes in a row as one. */
export function pathOf(url: string): string {
    const [beforeQuery = ''] = url.slice(url.indexOf('://') + 3).split(/[?#]/u, 1);
    const pathAt = beforeQuery.indexOf('/');

    return pathAt < 0 ? '/' : trimmed(beforeQuery.slice(pathAt)).replaceAll('//', '/');
}

/** The roaming network a path names as its last segment, `~/RNs/{RN_Id}`, without its percent-encoding; undefined for none. */
export function networkIdOfPath(path: string): string | undefined {
    const segments = path.split('/');
    const id = segments.at(-2) === 'RNs' ? unescaped(segments.at(-1) ?? '') : undefined;

    return id === '' ? undefined : id;
}
