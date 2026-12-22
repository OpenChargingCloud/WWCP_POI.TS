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

import { DCCSchema, parseXml, type XmlDocument, type XmlElement } from '@vanaheimr/dcc';
import type { CoseKey } from '@vanaheimr/cose';

import { timeOf, toTimestamp } from '../common.ts';
import { hash, type HashAlgorithm } from '../crypto/hash.ts';
import { verifySignature } from '../crypto/signature.ts';
import { bytesEqual, toBase64, toHex, utf8 } from '../encoding/text.ts';
import { POIError } from '../errors.ts';
import type { JSONObject } from '../json/value.ts';
import { KeyUsages, type POIPublicKey } from '../keys.ts';
import { traced, type VerificationTrace } from '../verificationTrace.ts';
import { ignoringCase } from '../network/identifications.ts';
import { idOf } from './json.ts';
import { laboratoryOf, networkIdOf, type Laboratory, type QIDigitalNetworkSource } from './network.ts';
import { QIDigitalItem } from './parts.ts';

// The XML calibration certificate of the PTB (concepts/QIDigital.md 3.4, `PTBCalibrationCertificate` of WWCP_POI3): a
// digital calibration certificate of the DCC schema 3.4.0-rc.4, its text as it is given, signed by XMLDSig in the forms
// DCC.NET and DCC.TS write: the whole document by one reference in exclusive canonicalization, enveloped by one signature
// or by two signatures subtracting all signatures of the root. It is read in the order and the words of WWCP_POI3, and
// verified as it verifies it: each signature by a signing key of its calibration laboratory, byte for byte the key it
// gives, valid on the whole issue date, that may sign calibration certificates; the laboratory accredited on that day.

const DCC_NAMESPACE = 'https://ptb.de/dcc';
const XMLDSIG_NAMESPACE = 'http://www.w3.org/2000/09/xmldsig#';
const XMLDSIG11_NAMESPACE = 'http://www.w3.org/2009/xmldsig11#';
const XPATH_FILTER2 = 'http://www.w3.org/2002/06/xmldsig-filter2';
const EXCLUSIVE_C14N = 'http://www.w3.org/2001/10/xml-exc-c14n#';
const ENVELOPED_SIGNATURE = 'http://www.w3.org/2000/09/xmldsig#enveloped-signature';

/** The schema version of the DCC it is of. */
export const PTB_DCC_SCHEMA_VERSION = '3.4.0-rc.4';

const LABORATORY_REF_TYPE = 'wwcp_calibrationLaboratoryId';
const DUE_REF_TYPE = 'wwcp_recalibrationDue';

/** The reference types naming its item, in the order they are read (`ItemRefTypes`). */
const ITEM_REF_TYPES = [
    'wwcp_chargingStationId',
    'wwcp_energyMeterId',
    'wwcp_manufacturerId',
    'wwcp_modelId',
    'wwcp_serialNumber',
    'wwcp_hardwareRevision',
    'wwcp_firmwareVersion',
] as const;

const ITEM_PROPERTIES: readonly (readonly [string, string])[] = [
    ['wwcp_manufacturerId', 'manufacturerId'],
    ['wwcp_modelId', 'modelId'],
    ['wwcp_serialNumber', 'serialNumber'],
    ['wwcp_hardwareRevision', 'hardwareRevision'],
    ['wwcp_firmwareVersion', 'firmwareVersion'],
];

type KeyKind = 'EC2' | 'AKP' | 'RSA';

interface SignatureMethod {
    readonly digestMethod: string;
    readonly digest: HashAlgorithm;
    readonly keyKind: KeyKind;
    readonly curve?: string;
    readonly algorithms: readonly string[];
}

const SHA256 = 'http://www.w3.org/2001/04/xmlenc#sha256';
const SHA384 = 'http://www.w3.org/2001/04/xmldsig-more#sha384';
const SHA512 = 'http://www.w3.org/2001/04/xmlenc#sha512';

const DIGESTS: Readonly<Record<string, HashAlgorithm>> = { [SHA256]: 'sha256', [SHA384]: 'sha384', [SHA512]: 'sha512' };

/** The signature methods it may be signed by, with their digest method and the keys that fit them (`SignatureMethods`). */
const SIGNATURE_METHODS: ReadonlyMap<string, SignatureMethod> = new Map(
    (
        [
            ['http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256', SHA256, 'EC2', 'P-256', ['ES256', 'ESP256']],
            ['http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384', SHA384, 'EC2', 'P-384', ['ES384', 'ESP384']],
            ['http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512', SHA512, 'EC2', 'P-521', ['ES512', 'ESP512']],
            ['http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44', SHA256, 'AKP', undefined, ['ML-DSA-44']],
            ['http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65', SHA512, 'AKP', undefined, ['ML-DSA-65']],
            ['http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87', SHA512, 'AKP', undefined, ['ML-DSA-87']],
            ['http://www.w3.org/2026/08/xmldsig-more#mldsa44-ed25519-sha512', SHA512, 'AKP', undefined, ['ML-DSA-44-Ed25519']],
            ['http://www.w3.org/2001/04/xmldsig-more#rsa-sha256', SHA256, 'RSA', undefined, ['RS256']],
            ['http://www.w3.org/2001/04/xmldsig-more#rsa-sha384', SHA384, 'RSA', undefined, ['RS384']],
            ['http://www.w3.org/2001/04/xmldsig-more#rsa-sha512', SHA512, 'RSA', undefined, ['RS512']],
        ] as const
    ).map(([uri, digestMethod, keyKind, curve, algorithms]) => [
        uri,
        {
            digestMethod,
            digest: DIGESTS[digestMethod] ?? 'sha256',
            keyKind,
            ...(curve === undefined ? {} : { curve }),
            algorithms,
        },
    ]),
);

const KEY_TYPE_EC2 = 2;
const KEY_TYPE_RSA = 3;
const KEY_TYPE_AKP = 7;

const XML_WHITE_SPACE = /[ \t\r\n]/gu;

const XML_DECLARATION_ENCODING = /^<\?xml[ \t\r\n][^?]*?encoding[ \t\r\n]*=[ \t\r\n]*(["'])(.*?)\1/u;
const DATE_WRITTEN = /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/u;
const DATE_PART = /^(-?)([0-9]{4,})-([0-9]{2})-([0-9]{2})/u;

// ---------------------------------------------------------------------------------------------------------------------------
// XML as System.Xml.Linq gives it

const isElement = (node: XmlElement['children'][number]): node is XmlElement => node.kind === 'element';

const named = (element: XmlElement, namespace: string, localName: string): boolean =>
    element.name.namespaceUri === namespace && element.name.localName === localName;

/** The child elements of an element (`XElement.Elements()`), of the given name where one is given. */
const elementsOf = (element: XmlElement | undefined, namespace?: string, localName?: string): XmlElement[] =>
    element === undefined
        ? []
        : element.children.filter(isElement).filter(child => namespace === undefined || named(child, namespace, localName ?? ''));

/** The first child element of the given name (`XElement.Element(name)`). */
const elementOf = (element: XmlElement | undefined, namespace: string, localName: string): XmlElement | undefined =>
    elementsOf(element, namespace, localName)[0];

/** The descendant elements of an element in document order (`XElement.Descendants()`). */
function descendantsOf(element: XmlElement): XmlElement[] {
    const found: XmlElement[] = [];
    const walk = (parent: XmlElement): void => {
        for (const child of parent.children.filter(isElement)) {
            found.push(child);
            walk(child);
        }
    };
    walk(element);
    return found;
}

/** The text of an element and all it holds, without comments (`XElement.Value`). */
const valueOf = (element: XmlElement): string =>
    element.children
        .map(child => (child.kind === 'text' ? child.value : child.kind === 'element' ? valueOf(child) : ''))
        .join('');

/** The value of an attribute in no namespace (`XElement.Attribute(name)?.Value`). */
const attributeOf = (element: XmlElement, localName: string): string | undefined =>
    element.attributes.find(attribute => attribute.name.namespaceUri === '' && attribute.name.localName === localName)?.value;

const hasElements = (element: XmlElement): boolean => element.children.some(isElement);

/** Whether the reference type of the element names the given token among those separated by XML white space (`HasRefType`). */
const hasRefType = (element: XmlElement, token: string): boolean =>
    (attributeOf(element, 'refType') ?? '').split(XML_WHITE_SPACE).includes(token);

const trimmedXML = (text: string): string => text.replace(/^[ \t\r\n]+|[ \t\r\n]+$/gu, '');

/**
 * Whether the text holds a processing instruction, which System.Xml reads and the reader of DCC.TS leaves out: `<?` outside
 * comments and character data, other than the XML declaration at its very beginning. Of well-formed XML only.
 */
function holdsProcessingInstruction(text: string): boolean {
    let position = 0;

    while (position < text.length) {
        const next = text.indexOf('<', position);

        if (next < 0) return false;

        if (text.startsWith('<!--', next)) {
            const end = text.indexOf('-->', next + 4);
            position = end < 0 ? text.length : end + 3;
            continue;
        }

        if (text.startsWith('<![CDATA[', next)) {
            const end = text.indexOf(']]>', next + 9);
            position = end < 0 ? text.length : end + 3;
            continue;
        }

        if (text.startsWith('<?', next) && !(next === 0 && /^<\?xml[ \t\r\n]/u.test(text))) return true;

        position = next + 1;
    }

    return false;
}

// ---------------------------------------------------------------------------------------------------------------------------
// Exclusive XML canonicalization without comments (https://www.w3.org/TR/xml-exc-c14n/), without inclusive namespaces

const escapedText = (text: string): string =>
    text.replace(/&/gu, '&amp;').replace(/</gu, '&lt;').replace(/>/gu, '&gt;').replace(/\r/gu, '&#xD;');

const escapedAttribute = (text: string): string =>
    text
        .replace(/&/gu, '&amp;')
        .replace(/</gu, '&lt;')
        .replace(/"/gu, '&quot;')
        .replace(/\t/gu, '&#x9;')
        .replace(/\n/gu, '&#xA;')
        .replace(/\r/gu, '&#xD;');

const ordinal = (left: string, right: string): number => (left < right ? -1 : left > right ? 1 : 0);

const qnameOf = (name: { readonly prefix: string; readonly localName: string }): string =>
    name.prefix === '' ? name.localName : `${name.prefix}:${name.localName}`;

/**
 * The given element in exclusive canonicalization, as the apex of the node set, without the elements `omitted` leaves out:
 * each namespace rendered where an element or one of its attributes visibly utilizes it and no output ancestor rendered it.
 */
function canonicalized(apex: XmlElement, omitted: (element: XmlElement) => boolean = () => false): string {
    const out: string[] = [];

    const visit = (element: XmlElement, rendered: ReadonlyMap<string, string>): void => {
        if (omitted(element)) return;

        const utilized = new Map<string, string>([[element.name.prefix, element.name.namespaceUri]]);

        for (const attribute of element.attributes)
            if (attribute.name.prefix !== '') utilized.set(attribute.name.prefix, attribute.name.namespaceUri);

        const declarations: [string, string][] = [];
        const next = new Map(rendered);

        for (const [prefix, namespace] of utilized) {
            if (prefix === 'xml') continue;

            const before = rendered.get(prefix) ?? (prefix === '' ? '' : undefined);

            if (before !== namespace) {
                declarations.push([prefix, namespace]);
                next.set(prefix, namespace);
            }
        }

        declarations.sort(([left], [right]) => ordinal(left, right));

        const attributes = [...element.attributes].sort(
            (left, right) =>
                ordinal(left.name.namespaceUri, right.name.namespaceUri) || ordinal(left.name.localName, right.name.localName),
        );

        out.push('<', qnameOf(element.name));

        for (const [prefix, namespace] of declarations)
            out.push(prefix === '' ? ' xmlns="' : ` xmlns:${prefix}="`, escapedAttribute(namespace), '"');

        for (const attribute of attributes) out.push(' ', qnameOf(attribute.name), '="', escapedAttribute(attribute.value), '"');

        out.push('>');

        for (const child of element.children)
            if (child.kind === 'text') out.push(escapedText(child.value));
            else if (child.kind === 'element') visit(child, next);

        out.push('</', qnameOf(element.name), '>');
    };

    visit(apex, new Map());

    return out.join('');
}

// ---------------------------------------------------------------------------------------------------------------------------
// Keys as SubjectPublicKeyInfo (DER)

const derLength = (length: number): number[] => {
    if (length < 0x80) return [length];
    const bytes: number[] = [];
    for (let rest = length; rest > 0; rest = Math.floor(rest / 256)) bytes.unshift(rest % 256);
    return [0x80 | bytes.length, ...bytes];
};

const tlv = (tag: number, content: readonly number[]): number[] => [tag, ...derLength(content.length), ...content];

function oid(text: string): number[] {
    const arcs = text.split('.').map(Number);
    const bytes = [(arcs[0] ?? 0) * 40 + (arcs[1] ?? 0)];
    for (const arc of arcs.slice(2)) {
        const base128: number[] = [arc % 128];
        for (let rest = Math.floor(arc / 128); rest > 0; rest = Math.floor(rest / 128)) base128.unshift(0x80 | (rest % 128));
        bytes.push(...base128);
    }
    return tlv(0x06, bytes);
}

const unsignedInteger = (bytes: readonly number[]): number[] => tlv(0x02, (bytes[0] ?? 0) >= 0x80 ? [0, ...bytes] : bytes);

const bitString = (bytes: readonly number[]): number[] => tlv(0x03, [0, ...bytes]);

const sequence = (...parts: readonly (readonly number[])[]): number[] => tlv(0x30, parts.flat());

const shortest = (bytes: Uint8Array): number[] => {
    const first = bytes.findIndex(octet => octet !== 0);
    return first < 0 ? [] : [...bytes.subarray(first)];
};

/** The SubjectPublicKeyInfo of an RSA key of the given modulus and exponent, both in their shortest form (`RSASubjectPublicKeyInfo`). */
function rsaSubjectPublicKeyInfo(modulus: Uint8Array, exponent: Uint8Array): Uint8Array | undefined {
    const n = shortest(modulus);
    const e = shortest(exponent);
    if (n.length === 0 || e.length === 0) return undefined;
    return Uint8Array.from(
        sequence(
            sequence(oid('1.2.840.113549.1.1.1'), [0x05, 0x00]),
            bitString(sequence(unsignedInteger(n), unsignedInteger(e))),
        ),
    );
}

/** The number of bits of an RSA modulus (`RSAModulusBits`). */
function rsaModulusBits(modulus: Uint8Array): number {
    const n = shortest(modulus);
    return n.length === 0 ? 0 : (n.length - 1) * 8 + (32 - Math.clz32(n[0] ?? 0));
}

const EC_CURVES: Readonly<Record<string, readonly [string, number]>> = {
    'P-256': ['1.2.840.10045.3.1.7', 32],
    'P-384': ['1.3.132.0.34', 48],
    'P-521': ['1.3.132.0.35', 66],
};

const AKP_ALGORITHMS: Readonly<Record<string, string>> = {
    'ML-DSA-44': '2.16.840.1.101.3.4.3.17',
    'ML-DSA-65': '2.16.840.1.101.3.4.3.18',
    'ML-DSA-87': '2.16.840.1.101.3.4.3.19',
    'ML-DSA-44-Ed25519': '1.3.6.1.5.5.7.6.39',
};

/** The SubjectPublicKeyInfo of a key of POI, as an XML signature gives it: of a key of the NIST curves, RSA or ML-DSA alone (`SubjectPublicKeyInfoOf`). */
export function subjectPublicKeyInfoOf(key: CoseKey): Uint8Array | undefined {
    if (key.keyType === KEY_TYPE_EC2) {
        const curve = EC_CURVES[key.curve?.name ?? ''];
        if (curve === undefined || key.x?.length !== curve[1] || key.y?.length !== curve[1]) return undefined;
        return Uint8Array.from(
            sequence(sequence(oid('1.2.840.10045.2.1'), oid(curve[0])), bitString([0x04, ...key.x, ...key.y])),
        );
    }

    if (key.keyType === KEY_TYPE_RSA && key.n !== null && key.e !== null) return rsaSubjectPublicKeyInfo(key.n, key.e);

    if (key.keyType === KEY_TYPE_AKP && key.pub !== null) {
        const algorithm = AKP_ALGORITHMS[key.algorithm?.name ?? ''];
        return algorithm === undefined ? undefined : Uint8Array.from(sequence(sequence(oid(algorithm)), bitString([...key.pub])));
    }

    return undefined;
}

/** Whether the signature method fits the key: its kind, its curve or size, its algorithm (`Fits`). */
function fits(method: SignatureMethod, key: CoseKey): boolean {
    const algorithm = key.algorithm?.name;
    switch (method.keyKind) {
        case 'EC2':
            return (
                key.keyType === KEY_TYPE_EC2 &&
                key.curve?.name === method.curve &&
                (algorithm === undefined || method.algorithms.includes(algorithm))
            );
        case 'RSA':
            return (
                key.keyType === KEY_TYPE_RSA &&
                key.n !== null &&
                rsaModulusBits(key.n) >= 2048 &&
                (algorithm === undefined || method.algorithms.includes(algorithm))
            );
        case 'AKP':
            return key.keyType === KEY_TYPE_AKP && algorithm !== undefined && method.algorithms.includes(algorithm);
    }
}

// ---------------------------------------------------------------------------------------------------------------------------
// Base64, dates

const BASE64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

/** The bytes of a Base64 text as `TryBase64` reads them: XML white space left out, as `Convert.FromBase64String` reads it, not empty. */
function base64Of(text: string): Uint8Array | undefined {
    const significant = text.replace(XML_WHITE_SPACE, '');

    if (significant.length === 0 || significant.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/u.test(significant))
        return undefined;

    const digits = significant.replace(/=+$/u, '');
    const bytes: number[] = [];
    let bits = 0,
        buffer = 0;

    for (const digit of digits) {
        buffer = (buffer << 6) | BASE64.indexOf(digit);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            bytes.push((buffer >> bits) & 0xff);
        }
    }

    return bytes.length > 0 ? Uint8Array.from(bytes) : undefined;
}

const DAYS = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

/** A date written as yyyy-MM-dd, as `TryParseDate` reads it: the start of its UTC day in milliseconds since 1970. */
function dateOf(text: string): number | undefined {
    if (!DATE_WRITTEN.test(text)) return undefined;

    const year = Number(text.slice(0, 4)),
        month = Number(text.slice(5, 7)),
        day = Number(text.slice(8, 10));
    const leap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;

    if (year < 1 || month < 1 || month > 12 || day < 1 || day > (month === 2 && leap ? 29 : (DAYS[month - 1] ?? 0)))
        return undefined;

    const date = new Date(0);
    date.setUTCFullYear(year, month - 1, day);
    return date.getTime();
}

/** Two dates compared as `CompareDates` compares them: by their beginning written as a date, one not so before one so. */
function compareDates(left: string, right: string): number {
    const of = (text: string): readonly [bigint, number, number] | undefined => {
        const match = DATE_PART.exec(trimmedXML(text));
        if (match === null) return undefined;
        const [, sign = '', year = '0', month = '0', day = '0'] = match;
        return [(sign === '-' ? -1n : 1n) * BigInt(year), Number(month), Number(day)];
    };

    const date1 = of(left);
    const date2 = of(right);

    if (date1 === undefined || date2 === undefined) return (date1 === undefined ? 0 : 1) - (date2 === undefined ? 0 : 1);

    return date1[0] !== date2[0]
        ? date1[0] < date2[0]
            ? -1
            : 1
        : date1[1] !== date2[1]
          ? Math.sign(date1[1] - date2[1])
          : Math.sign(date1[2] - date2[2]);
}

const DAY = 86_400_000;

// ---------------------------------------------------------------------------------------------------------------------------

/** A signature of an XML calibration certificate: its number, its method and the public key it gives. */
export interface PTBCalibrationCertificateSignature {
    readonly number: number;
    readonly signatureMethod: string;
    /** The SubjectPublicKeyInfo it gives, DER encoded. */
    readonly publicKey: Uint8Array;
}

interface ParsedSignature extends PTBCalibrationCertificateSignature {
    readonly element: XmlElement;
    readonly method: SignatureMethod;
}

const refused = (message: string): POIError => new POIError(message, { code: 'QI_DOCUMENT_INVALID' });

/** An XML calibration certificate of the PTB (concepts/QIDigital.md 3.4), as WWCP_POI3 reads and verifies it. */
export class PTBCalibrationCertificate {
    private constructor(
        /** Its text, as it was given. */
        public readonly text: string,
        /** The SHA-256 of its UTF-8 bytes, lower case hex. */
        public readonly digest: string,
        public readonly id: string,
        public readonly calibrationLaboratoryId: string,
        public readonly calibrationLaboratoryCode: string | undefined,
        public readonly item: QIDigitalItem,
        /** The start of its issue day, UTC. */
        public readonly issueDate: number,
        /** The start of the day it is due for recalibration, UTC, if it names one. */
        public readonly recalibrationDue: number | undefined,
        private readonly parsedSignatures: readonly ParsedSignature[],
        public readonly conformities: readonly string[],
        private readonly document: XmlDocument,
    ) {}

    /** Its signatures, in their order. */
    public get signatures(): readonly PTBCalibrationCertificateSignature[] {
        return this.parsedSignatures.map(({ number, signatureMethod, publicKey }) => ({ number, signatureMethod, publicKey }));
    }

    /** When it counts as signed: the start of its issue day. */
    public get signedAt(): number {
        return this.issueDate;
    }

    /** The last instant of its issue day, as timestamps are written: 23:59:59.999Z. */
    public get issueDateEnd(): number {
        return this.issueDate + DAY - 1;
    }

    /** When it is due for recalibration, if it names a day. */
    public get recalibrationDueAt(): number | undefined {
        return this.recalibrationDue;
    }

    public get documentText(): string {
        return `the XML calibration certificate '${this.id}'`;
    }

    public get issuerText(): string {
        return `the calibration laboratory '${this.calibrationLaboratoryId}'`;
    }

    /** Whether it states conformities and all of them pass. */
    public get passes(): boolean {
        return this.conformities.length > 0 && this.conformities.every(conformity => conformity === 'pass');
    }

    /** Whether its item is due to be calibrated again at the given time. */
    public isDueAt(at: number | Date | string): boolean {
        return this.recalibrationDue !== undefined && timeOf(at) >= this.recalibrationDue;
    }

    /** Reads the text of an XML calibration certificate, in the words and the order of WWCP_POI3. Its signatures are not verified here. */
    public static parse(text: string): PTBCalibrationCertificate {
        // 1. Its text and its encoding.
        if (text.startsWith('\uFEFF')) throw refused('The XML calibration certificate must not begin with a byte order mark!');

        const encoding = XML_DECLARATION_ENCODING.exec(text);

        if (encoding !== null && ignoringCase(encoding[2] ?? '') !== 'UTF-8')
            throw refused('The XML calibration certificate must be encoded in UTF-8!');

        const digest = toHex(hash('sha256', utf8(text)));

        // 2. Well-formed, without a document type declaration and without processing instructions.
        let document: XmlDocument;

        try {
            document = parseXml(text, { preserveWhitespace: true });
        } catch (e) {
            throw refused(
                `The XML calibration certificate is no well-formed XML!: ${e instanceof Error ? e.message : String(e)}`,
            );
        }

        if (holdsProcessingInstruction(text))
            throw refused('The XML calibration certificate is no well-formed XML!: it must not hold processing instructions');

        // 3. Its root and its schema version.
        const root = document.root;

        if (!named(root, DCC_NAMESPACE, 'digitalCalibrationCertificate'))
            throw refused('The XML calibration certificate is no digital calibration certificate of the PTB!');

        if (attributeOf(root, 'schemaVersion') !== PTB_DCC_SCHEMA_VERSION)
            throw refused(`The XML calibration certificate must have the schema version '${PTB_DCC_SCHEMA_VERSION}'!`);

        // 4. Valid against the schemas.
        let validation: ReturnType<typeof DCCSchema.validate>;

        try {
            validation = DCCSchema.validate(text);
        } catch (e) {
            throw refused(
                `The XML calibration certificate is not valid against the DCC ${PTB_DCC_SCHEMA_VERSION} schema!: ${e instanceof Error ? e.message : String(e)}`,
            );
        }

        if (!validation.isValid)
            throw refused(
                `The XML calibration certificate is not valid against the DCC ${PTB_DCC_SCHEMA_VERSION} schema!` +
                    (validation.errors.length > 0 ? `: ${validation.errors[0] ?? ''}` : ''),
            );

        const administrativeData = elementOf(root, DCC_NAMESPACE, 'administrativeData');
        const coreData = elementOf(administrativeData, DCC_NAMESPACE, 'coreData');

        // 5. Its identification, which the schema leaves without white space at its ends.
        const uniqueIdentifier = elementOf(coreData, DCC_NAMESPACE, 'uniqueIdentifier');
        const id = uniqueIdentifier === undefined ? '' : valueOf(uniqueIdentifier);

        // 6. Its calibration laboratory.
        const laboratories = elementsOf(
            elementOf(coreData, DCC_NAMESPACE, 'identifications'),
            DCC_NAMESPACE,
            'identification',
        ).filter(identification => hasRefType(identification, LABORATORY_REF_TYPE));

        const [laboratory] = laboratories;

        if (laboratory === undefined || laboratories.length !== 1)
            throw refused(
                `The XML calibration certificate '${id}' must name its calibration laboratory exactly once by the reference type '${LABORATORY_REF_TYPE}'!`,
            );

        const laboratoryValue = elementOf(laboratory, DCC_NAMESPACE, 'value');
        const laboratoryIdText = laboratoryValue === undefined ? '' : valueOf(laboratoryValue);
        const laboratoryId = idOf(laboratoryIdText);

        if (laboratoryId === undefined)
            throw refused(
                `The calibration laboratory identification '${laboratoryIdText}' of the XML calibration certificate '${id}' is invalid!`,
            );

        // 7. Its item.
        const items = elementsOf(elementOf(administrativeData, DCC_NAMESPACE, 'items'), DCC_NAMESPACE, 'item');
        const [itemElement] = items;

        if (itemElement === undefined || items.length !== 1)
            throw refused(`The XML calibration certificate '${id}' must name exactly one item!`);

        const itemIdentifications = elementsOf(
            elementOf(itemElement, DCC_NAMESPACE, 'identifications'),
            DCC_NAMESPACE,
            'identification',
        );
        const itemValues = new Map<string, string>();

        for (const refType of ITEM_REF_TYPES) {
            const named = itemIdentifications.filter(identification => hasRefType(identification, refType));

            if (named.length > 1)
                throw refused(`The XML calibration certificate '${id}' names the reference type '${refType}' more than once!`);

            const [only] = named;

            if (only !== undefined) {
                const value = elementOf(only, DCC_NAMESPACE, 'value');
                itemValues.set(refType, value === undefined ? '' : valueOf(value));
            }
        }

        const chargingStationId = itemValues.get('wwcp_chargingStationId');
        const energyMeterId = itemValues.get('wwcp_energyMeterId');

        if ((chargingStationId === undefined) === (energyMeterId === undefined))
            throw refused(
                `The XML calibration certificate '${id}' must name its item by exactly one of 'wwcp_energyMeterId' and 'wwcp_chargingStationId'!`,
            );

        const itemJSON: JSONObject = {
            type: chargingStationId !== undefined ? 'ChargingStation' : 'EnergyMeter',
            id: chargingStationId ?? energyMeterId ?? '',
        };

        for (const [refType, property] of ITEM_PROPERTIES) {
            const value = itemValues.get(refType);
            if (value !== undefined) itemJSON[property] = value;
        }

        const item = QIDigitalItem.parse(itemJSON);

        // 8. Its issue date.
        const issueDateElement = elementOf(coreData, DCC_NAMESPACE, 'issueDate');

        if (issueDateElement === undefined) throw refused(`The XML calibration certificate '${id}' must give its issue date!`);

        const issueDateText = valueOf(issueDateElement);
        const issueDate = dateOf(issueDateText);

        if (issueDate === undefined)
            throw refused(`The issue date of the XML calibration certificate '${id}' must be written as yyyy-MM-dd!`);

        const endPerformance = elementOf(coreData, DCC_NAMESPACE, 'endPerformanceDate');
        const endPerformanceDate = endPerformance === undefined ? '' : valueOf(endPerformance);

        if (compareDates(issueDateText, endPerformanceDate) < 0)
            throw refused(
                `The issue date of the XML calibration certificate '${id}' must not be before its end performance date!`,
            );

        // 9. When it is due for recalibration.
        const dueStatements = elementsOf(
            elementOf(administrativeData, DCC_NAMESPACE, 'statements'),
            DCC_NAMESPACE,
            'statement',
        ).filter(statement => hasRefType(statement, DUE_REF_TYPE));

        let recalibrationDue: number | undefined;

        if (dueStatements.length > 1)
            throw refused(`The XML calibration certificate '${id}' names more than one recalibration due date!`);

        const [dueStatement] = dueStatements;

        if (dueStatement !== undefined) {
            const dueDateElement = elementOf(dueStatement, DCC_NAMESPACE, 'date');

            if (dueDateElement === undefined)
                throw refused(`The recalibration due statement of the XML calibration certificate '${id}' must give its date!`);

            const dueDateText = valueOf(dueDateElement);
            const dueDate = dateOf(dueDateText);

            if (dueDate === undefined)
                throw refused(
                    `The recalibration due date of the XML calibration certificate '${id}' must be written as yyyy-MM-dd!`,
                );

            if (compareDates(dueDateText, endPerformanceDate) <= 0)
                throw refused(
                    `The recalibration due date of the XML calibration certificate '${id}' must be after its end performance date!`,
                );

            recalibrationDue = dueDate;
        }

        // 10. Its signatures.
        const signatureElements = elementsOf(root, XMLDSIG_NAMESPACE, 'Signature');

        if (
            signatureElements.length < 1 ||
            signatureElements.length > 2 ||
            descendantsOf(root).filter(element => named(element, XMLDSIG_NAMESPACE, 'Signature')).length !==
                signatureElements.length
        )
            throw refused(`The XML calibration certificate '${id}' must be signed by one or two signatures of its root element!`);

        const signatures: ParsedSignature[] = [];

        for (const [index, signature] of signatureElements.entries()) {
            const number = index + 1;

            // Its key: exactly one DER encoded key value or one RSA key value, and nothing else.
            const publicKey = publicKeyOf(signature);

            if (publicKey === undefined)
                throw refused(
                    `The signature ${String(number)} of the XML calibration certificate '${id}' must give exactly one DER encoded key value or RSA key value and no other key information!`,
                );

            // Its method: one of the table.
            const signedInfo = elementOf(signature, XMLDSIG_NAMESPACE, 'SignedInfo');
            const methodElement = elementOf(signedInfo, XMLDSIG_NAMESPACE, 'SignatureMethod');
            const signatureMethod = methodElement === undefined ? '' : (attributeOf(methodElement, 'Algorithm') ?? '');
            const method = SIGNATURE_METHODS.get(signatureMethod);

            if (method === undefined)
                throw refused(
                    `The signature method '${signatureMethod}' of the signature ${String(number)} of the XML calibration certificate '${id}' is not supported!`,
                );

            // Its form: the whole document by one reference in exclusive canonicalization, as DCC.NET and DCC.TS write it.
            if (signedInfo === undefined || !signsTheWholeDocument(signedInfo, method.digestMethod, signatureElements.length))
                throw refused(
                    `The signature ${String(number)} of the XML calibration certificate '${id}' must sign the whole document by one reference in exclusive canonicalization!`,
                );

            signatures.push({ number, signatureMethod, publicKey, element: signature, method });
        }

        // Its conformities.
        const conformities: string[] = [];

        for (const element of descendantsOf(root))
            if (named(element, DCC_NAMESPACE, 'conformity')) conformities.push(trimmedXML(valueOf(element)));
            else if (named(element, DCC_NAMESPACE, 'conformityXMLList'))
                conformities.push(
                    ...valueOf(element)
                        .split(XML_WHITE_SPACE)
                        .filter(token => token.length > 0),
                );

        const code = elementOf(
            elementOf(administrativeData, DCC_NAMESPACE, 'calibrationLaboratory'),
            DCC_NAMESPACE,
            'calibrationLaboratoryCode',
        );

        return new PTBCalibrationCertificate(
            text,
            digest,
            id,
            laboratoryId,
            code === undefined ? undefined : valueOf(code),
            item,
            issueDate,
            recalibrationDue,
            signatures,
            conformities,
            document,
        );
    }

    /**
     * Verifies it against the given roaming network or verified station proof (`TryVerify`): signed by signing keys of its
     * calibration laboratory, a laboratory of the network, each the key its signature gives, of a fitting method, valid on
     * the whole issue date and at the given time, that may sign calibration certificates, the signature valid; the
     * laboratory accredited on its issue date for its item under the code it names, and at all unless
     * `requireAccreditation` is false; its item a charging station or an energy meter of the network as it calibrated it.
     * Gives the signing keys of its signatures, in their order.
     */
    public verify(
        network: QIDigitalNetworkSource,
        at?: number | Date | string,
        requireAccreditation = true,
        trace?: VerificationTrace,
    ): readonly POIPublicKey[] {
        const context = { inputDigest: this.digest, signedAt: this.signedAt };
        const issuer = traced(
            trace,
            'qi.ptb.laboratory',
            () => {
                const laboratory = laboratoryOf(network, this.calibrationLaboratoryId);

                if (laboratory === undefined)
                    throw new POIError(
                        `The calibration laboratory '${this.calibrationLaboratoryId}' of ${this.documentText} is not one of the roaming network '${networkIdOf(network)}'!`,
                        { code: 'QI_DOCUMENT_INVALID' },
                    );
                return laboratory;
            },
            undefined,
            context,
        );

        const evaluatedAt = at === undefined ? undefined : timeOf(at);
        const keys: POIPublicKey[] = [];
        for (const signature of this.parsedSignatures) {
            keys.push(
                traced(
                    trace,
                    'qi.ptb.signature',
                    () => this.verifySigner(issuer, signature, keys, evaluatedAt),
                    key => ({ keyId: key.id }),
                    evaluatedAt === undefined ? context : { ...context, evaluatedAt },
                ),
            );
        }

        if (requireAccreditation || this.calibrationLaboratoryCode !== undefined)
            traced(
                trace,
                'qi.ptb.accreditation',
                () => {
                    this.verifyAccreditation(issuer, requireAccreditation);
                },
                undefined,
                context,
            );
        else trace?.record('qi.ptb.accreditation', 'ignored', context);

        traced(
            trace,
            'qi.ptb.item',
            () => {
                this.item.verify(network);
            },
            undefined,
            context,
        );
        return keys;
    }

    private verifySigner(
        laboratory: Laboratory,
        signature: ParsedSignature,
        keys: readonly POIPublicKey[],
        at?: number,
    ): POIPublicKey {
        const issueDay = toTimestamp(this.issueDate).slice(0, 10);
        // Its public key, byte for byte one of a signing key of the laboratory.
        const key = laboratory.signingKeys.find(signingKey => {
            const spki = subjectPublicKeyInfoOf(signingKey.key);
            return spki !== undefined && bytesEqual(spki, signature.publicKey);
        });

        if (key === undefined)
            throw new POIError(
                `The public key of the signature ${String(signature.number)} of ${this.documentText} is no signing key of the calibration laboratory '${this.calibrationLaboratoryId}'!`,
                { code: 'SIGNATURE_KEY_MISMATCH' },
            );

        if (keys.some(earlier => earlier.id === key.id))
            throw new POIError(`The signatures of ${this.documentText} must be made by two different keys!`, {
                code: 'SIGNATURE_KEY_MISMATCH',
            });

        // Its method, the one of the table for that key.
        if (!fits(signature.method, key.key))
            throw new POIError(
                `The signature method '${signature.signatureMethod}' of the signature ${String(signature.number)} of ${this.documentText} does not fit the key '${key.id}'!`,
                { code: 'SIGNATURE_KEY_MISMATCH' },
            );

        // Valid on the whole issue date, and at the given time.
        if (!key.isValidAt(this.signedAt) || !key.isValidAt(this.issueDateEnd))
            throw new POIError(
                `The signing key '${key.id}' of the calibration laboratory '${this.calibrationLaboratoryId}' is not valid on the whole issue date ${issueDay} of ${this.documentText}!`,
                { code: 'SIGNATURE_INVALID' },
            );

        if (at !== undefined && !key.isValidAt(at))
            throw new POIError(
                `The signing key '${key.id}' of the calibration laboratory '${this.calibrationLaboratoryId}' is not valid at ${toTimestamp(at)}!`,
                { code: 'SIGNATURE_INVALID' },
            );

        // May sign calibration certificates.
        if (!key.maySign(KeyUsages.CalibrationCertificates))
            throw new POIError(
                `The signing key '${key.id}' of the calibration laboratory '${this.calibrationLaboratoryId}' may not sign '${KeyUsages.CalibrationCertificates}', only ${key.usages.map(usage => `'${usage}'`).join(', ')}!`,
                { code: 'SIGNATURE_KEY_MISMATCH' },
            );

        // The signature itself, with this key of the network and with no other.
        if (!this.verifiesWith(signature, key))
            throw new POIError(`The signature ${String(signature.number)} of ${this.documentText} is invalid!`, {
                code: 'SIGNATURE_INVALID',
            });

        return key;
    }

    private verifyAccreditation(laboratory: Laboratory, requireAccreditation: boolean): void {
        const issueDay = toTimestamp(this.issueDate).slice(0, 10);
        // Its accreditation and its code, valid on the whole issue date.
        const forItem = this.item.type === 'ChargingStation' ? 'a charging station' : 'an energy meter';

        if (
            this.calibrationLaboratoryCode !== undefined &&
            this.accreditationOnDay(laboratory, this.calibrationLaboratoryCode) === undefined
        )
            throw new POIError(
                `The calibration laboratory code '${this.calibrationLaboratoryCode}' of ${this.documentText} is no accreditation of the calibration laboratory '${this.calibrationLaboratoryId}' for ${forItem} valid on ${issueDay}!`,
                { code: 'QI_DOCUMENT_INVALID' },
            );

        if (requireAccreditation && this.accreditationOnDay(laboratory) === undefined)
            throw new POIError(
                `The calibration laboratory '${this.calibrationLaboratoryId}' names no accreditation for ${forItem} valid on ${issueDay}!`,
                { code: 'QI_DOCUMENT_INVALID' },
            );
    }

    /** An accreditation of the laboratory covering its item on the whole issue day, of the given code compared without case (`TryGetAccreditationOnDay`). */
    private accreditationOnDay(laboratory: Laboratory, code?: string): Laboratory['accreditations'][number] | undefined {
        const covers = (accreditation: Laboratory['accreditations'][number], at: number): boolean =>
            accreditation.itemTypes.includes(this.item.type) && accreditation.validFrom <= at && at <= accreditation.validUntil;
        return laboratory.accreditations.find(
            accreditation =>
                covers(accreditation, this.signedAt) &&
                covers(accreditation, this.issueDateEnd) &&
                (code === undefined || ignoringCase(accreditation.number) === ignoringCase(code)),
        );
    }

    /**
     * Whether the signature verifies with the key, as DCC.NET verifies it: the digest of the document without the signatures
     * its first transform takes away, in exclusive canonicalization, the one it names; its signature value of its signed
     * information in exclusive canonicalization, by the key (`VerifiesWith`).
     */
    private verifiesWith(signature: ParsedSignature, key: POIPublicKey): boolean {
        try {
            const signedInfo = elementOf(signature.element, XMLDSIG_NAMESPACE, 'SignedInfo');
            const reference = elementOf(signedInfo, XMLDSIG_NAMESPACE, 'Reference');
            const transforms = elementsOf(elementOf(reference, XMLDSIG_NAMESPACE, 'Transforms'), XMLDSIG_NAMESPACE, 'Transform');
            const digestValue = elementOf(reference, XMLDSIG_NAMESPACE, 'DigestValue');
            const value = elementOf(signature.element, XMLDSIG_NAMESPACE, 'SignatureValue');

            if (signedInfo === undefined || digestValue === undefined || value === undefined) return false;

            const root = this.document.root;
            const enveloped = transforms[0] !== undefined && attributeOf(transforms[0], 'Algorithm') === ENVELOPED_SIGNATURE;
            const signatures = new Set(elementsOf(root, XMLDSIG_NAMESPACE, 'Signature'));
            const omitted = (element: XmlElement): boolean =>
                enveloped ? element === signature.element : signatures.has(element);

            const expected = base64Of(valueOf(digestValue));
            const actual = hash(signature.method.digest, utf8(canonicalized(root, omitted)));

            if (expected === undefined || !bytesEqual(expected, actual)) return false;

            const signatureValue = base64Of(valueOf(value));

            if (signatureValue === undefined) return false;

            const algorithm = key.key.algorithm?.name ?? signature.method.algorithms[0] ?? '';

            verifySignature(algorithm, key.key, utf8(canonicalized(signedInfo)), toBase64(signatureValue));

            return true;
        } catch {
            return false;
        }
    }

    public toString(): string {
        return `${this.documentText}, issued ${toTimestamp(this.issueDate).slice(0, 10)} by ${this.issuerText}`;
    }
}

/** The public key a signature gives: one DER encoded key value, or one RSA key value, and no other key information (`TryPublicKeyOf`). */
function publicKeyOf(signature: XmlElement): Uint8Array | undefined {
    const keyInfo = elementsOf(elementOf(signature, XMLDSIG_NAMESPACE, 'KeyInfo'));
    const [only] = keyInfo;

    if (only === undefined || keyInfo.length !== 1) return undefined;

    if (named(only, XMLDSIG11_NAMESPACE, 'DEREncodedKeyValue')) return base64Of(valueOf(only));

    if (!named(only, XMLDSIG_NAMESPACE, 'KeyValue')) return undefined;

    const keyValue = elementsOf(only);
    const [rsaKeyValue] = keyValue;

    if (rsaKeyValue === undefined || keyValue.length !== 1 || !named(rsaKeyValue, XMLDSIG_NAMESPACE, 'RSAKeyValue'))
        return undefined;

    const [modulusElement, exponentElement, ...more] = elementsOf(rsaKeyValue);

    if (
        modulusElement === undefined ||
        exponentElement === undefined ||
        more.length > 0 ||
        !named(modulusElement, XMLDSIG_NAMESPACE, 'Modulus') ||
        !named(exponentElement, XMLDSIG_NAMESPACE, 'Exponent')
    )
        return undefined;

    const modulus = base64Of(valueOf(modulusElement));
    const exponent = base64Of(valueOf(exponentElement));

    if (modulus === undefined || exponent === undefined) return undefined;

    const spki = rsaSubjectPublicKeyInfo(modulus, exponent);

    return spki !== undefined && spki.length > 0 ? spki : undefined;
}

/** Whether the signed information signs the whole document by one reference in exclusive canonicalization (`SignsTheWholeDocument`). */
function signsTheWholeDocument(signedInfo: XmlElement, digestMethod: string, signatureCount: number): boolean {
    const [canonicalization, method, reference, ...more] = elementsOf(signedInfo);

    if (
        canonicalization === undefined ||
        method === undefined ||
        reference === undefined ||
        more.length > 0 ||
        !named(canonicalization, XMLDSIG_NAMESPACE, 'CanonicalizationMethod') ||
        attributeOf(canonicalization, 'Algorithm') !== EXCLUSIVE_C14N ||
        hasElements(canonicalization) ||
        !named(method, XMLDSIG_NAMESPACE, 'SignatureMethod') ||
        hasElements(method) ||
        trimmedXML(valueOf(method)).length > 0 ||
        !named(reference, XMLDSIG_NAMESPACE, 'Reference')
    )
        return false;

    if (attributeOf(reference, 'URI') !== '') return false;

    const [transformsElement, digestElement, digestValue, ...rest] = elementsOf(reference);

    if (
        transformsElement === undefined ||
        digestElement === undefined ||
        digestValue === undefined ||
        rest.length > 0 ||
        !named(transformsElement, XMLDSIG_NAMESPACE, 'Transforms') ||
        !named(digestElement, XMLDSIG_NAMESPACE, 'DigestMethod') ||
        attributeOf(digestElement, 'Algorithm') !== digestMethod ||
        hasElements(digestElement) ||
        !named(digestValue, XMLDSIG_NAMESPACE, 'DigestValue')
    )
        return false;

    const transforms = elementsOf(transformsElement);
    const [first, second] = transforms;

    if (
        first === undefined ||
        second === undefined ||
        transforms.length !== 2 ||
        transforms.some(transform => !named(transform, XMLDSIG_NAMESPACE, 'Transform'))
    )
        return false;

    // First: the enveloped signature transform of a single signature, or subtracting all signatures of the root.
    switch (attributeOf(first, 'Algorithm')) {
        case ENVELOPED_SIGNATURE:
            if (signatureCount !== 1 || hasElements(first)) return false;
            break;

        case XPATH_FILTER2: {
            const xpaths = elementsOf(first);
            const [xpath] = xpaths;
            if (
                xpath === undefined ||
                xpaths.length !== 1 ||
                !named(xpath, XPATH_FILTER2, 'XPath') ||
                attributeOf(xpath, 'Filter') !== 'subtract' ||
                hasElements(xpath) ||
                trimmedXML(valueOf(xpath)) !== '/*/ds:Signature' ||
                xpath.inScopeNamespaces['ds'] !== XMLDSIG_NAMESPACE
            )
                return false;
            break;
        }

        default:
            return false;
    }

    // Then: exclusive canonicalization without inclusive namespaces.
    return attributeOf(second, 'Algorithm') === EXCLUSIVE_C14N && !hasElements(second);
}
