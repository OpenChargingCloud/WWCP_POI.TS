import { createHash, generateKeyPairSync, sign, verify, webcrypto, type KeyObject } from 'node:crypto';

import { CoseCurves, CoseKey } from '@vanaheimr/cose';
import { DCCSignatureAlgorithm, DCCXmlSignature, type DCCSigningKey } from '@vanaheimr/dcc';
import { describe, expect, it } from 'vitest';

import { AT, asText, defined, readJSON, readText } from './helpers.ts';

import { toBase64, toHex } from '../src/encoding/text.ts';
import { clone, type JSONObject } from '../src/json/value.ts';
import { RoamingNetwork } from '../src/network/roamingNetwork.ts';
import {
    PTBCalibrationCertificate,
    PTB_DCC_SCHEMA_VERSION,
    subjectPublicKeyInfoOf,
} from '../src/qidigital/ptbCalibrationCertificate.ts';
import {
    check,
    qiDigitalLaboratoryIds,
    VerificationTrace,
    verifyQIDigitalBundle,
    type POIErrorCode,
    type VerificationStepId,
    type VerifyQIDigitalBundleRequest,
} from '../src/index.ts';

// The XML calibration certificate of the PTB of example A17 (PTBCalibrationCertificate of WWCP_POI 9634070): first as
// EM-LAB of the frozen run signed it, against QA as the run published it; then, to change it at will, signed again here
// with new P-256 keys, which EM-LAB holds for its calibration certificates in a copy of that QA.

const XML = readText('published/EM-LAB-DCC-2026-0815.xml');
const PUBLISHED = RoamingNetwork.parse(readJSON('published/QA.json'));
const LAB_KEY_ID = 'a08cd8022cb23c95ef948b827a3d63528dc5cecdf715eb08e6a85204d7c5b4bc';
const DOCUMENT = "the XML calibration certificate 'DCC-2026-0815'";
const ISSUED = Date.parse('2026-12-20T00:00:00.000Z');
const DUE = Date.parse('2034-12-20T00:00:00.000Z');

const documentsOfA14 = [
    'published/PTB-DE-26-M-PTB-0108.json',
    'published/PTB-DE-26-QS-PTB-0042.json',
    'published/SAALE-DoC-SM-3-2026-01.json',
    'published/EM-LAB-DCC-2026-0815.json',
].map(file => readJSON(file));

/** Why the given function is refused, word for word. */
function refusal(run: () => unknown): string {
    try {
        run();
    } catch (e) {
        return e instanceof Error ? e.message : String(e);
    }
    throw new Error('Taken!');
}

/** A new P-256 key: its identification and COSE key as QA holds them, and a signing key as DCC.NET takes it. */
function p256(): { id: string; key: string; signing: DCCSigningKey } {
    const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const jwk = publicKey.export({ format: 'jwk' });
    const cose = CoseKey.fromCoordinates(
        CoseCurves.P256,
        Buffer.from(String(jwk.x), 'base64url'),
        Buffer.from(String(jwk.y), 'base64url'),
    );

    return {
        id: toHex(cose.thumbprint('sha256')),
        key: toBase64(cose.toBytes()),
        signing: signingKeyOf(privateKey, publicKey),
    };
}

const ECDSA_P256 = { name: 'ECDSA', namedCurve: 'P-256' };
const ECDSA_SHA256 = { name: 'ECDSA', hash: 'SHA-256' };

/** A signing key as DCC.NET takes it, signing by WebCrypto (IEEE P1363, as XML signatures want it). */
const signingKeyOf = (privateKey: KeyObject, publicKey: KeyObject): DCCSigningKey => ({
    algorithm: DCCSignatureAlgorithm.ECDSA_P256_SHA256,
    exportSubjectPublicKeyInfo: () => new Uint8Array(publicKey.export({ format: 'der', type: 'spki' })),
    verify: async (message, signature): Promise<boolean> => {
        const key = await webcrypto.subtle.importKey(
            'spki',
            publicKey.export({ format: 'der', type: 'spki' }),
            ECDSA_P256,
            false,
            ['verify'],
        );
        return webcrypto.subtle.verify(ECDSA_SHA256, key, new Uint8Array(signature), new Uint8Array(message));
    },
    sign: async (message): Promise<Uint8Array> => {
        const key = await webcrypto.subtle.importKey(
            'pkcs8',
            privateKey.export({ format: 'der', type: 'pkcs8' }),
            ECDSA_P256,
            false,
            ['sign'],
        );
        return new Uint8Array(await webcrypto.subtle.sign(ECDSA_SHA256, key, new Uint8Array(message)));
    },
});

const FIRST = p256();
const SECOND = p256();

/** The certificate without its signature, changed as given. */
const unsigned = (change: (xml: string) => string = xml => xml): string =>
    change(XML.replace(/<Signature xmlns="http:\/\/www\.w3\.org\/2000\/09\/xmldsig#">[\s\S]*?<\/Signature>/u, ''));

/** The given XML signed by the given keys, one after the other, as DCC.NET signs it: for two, each with the transform for co-signing. */
async function signedBy(xml: string, ...keys: readonly DCCSigningKey[]): Promise<string> {
    let signed = xml;
    for (const [index, signingKey] of keys.entries())
        signed = await DCCXmlSignature.sign(signed, { signingKey, allowCoSigning: keys.length > 1 || index > 0 });
    return signed;
}

/**
 * QA of the run, EM-LAB holding the run's keys and the two new ones for its calibration certificates, the first one with
 * the given usages instead; accredited for the given types of items.
 */
function network(
    firstUsages: readonly string[] = ['calibrationCertificates'],
    notAfter = '2036-12-20T00:00:00.000Z',
    itemTypes = ['EnergyMeter'],
    validity: { validFrom?: string; validUntil?: string } = {},
    first: { id: string; key: string } = FIRST,
): RoamingNetwork {
    const json = clone(readJSON('published/QA.json') as JSONObject);
    delete json['eTags'];

    const lab = defined((json['calibrationLaboratories'] as JSONObject[]).find(laboratory => laboratory['@id'] === 'EM-LAB'));
    for (const accreditation of lab['accreditations'] as JSONObject[])
        Object.assign(accreditation, validity, { itemTypes: [...itemTypes] });
    lab['signingKeys'] = [
        ...(lab['signingKeys'] as JSONObject[]),
        { '@id': first.id, key: first.key, notAfter, usages: [...firstUsages] },
        { '@id': SECOND.id, key: SECOND.key, notAfter, usages: ['calibrationCertificates'] },
    ].sort((left, right) => (asText(left['@id']) < asText(right['@id']) ? -1 : 1));

    return RoamingNetwork.parse(json);
}

describe('The XML calibration certificate of the PTB (example A17)', () => {
    it('reads it as EM-LAB signed it, and checks it against QA', () => {
        const certificate = PTBCalibrationCertificate.parse(XML);

        expect(certificate.id).toBe('DCC-2026-0815');
        expect(certificate.calibrationLaboratoryId).toBe('EM-LAB');
        expect(certificate.calibrationLaboratoryCode).toBe('D-K-12345-01-00');
        expect(certificate.item.text).toBe("energy meter 'DE*GEF*M2*1'");
        expect(certificate.item.serialNumber).toBe('ACM-2026-002-1');
        expect(certificate.issueDate).toBe(ISSUED);
        expect(certificate.signedAt).toBe(ISSUED);
        expect(certificate.issueDateEnd).toBe(ISSUED + 86_400_000 - 1);
        expect(certificate.recalibrationDueAt).toBe(DUE);
        expect(certificate.passes).toBe(true);
        expect(certificate.isDueAt(DUE - 1)).toBe(false);
        expect(certificate.isDueAt(DUE)).toBe(true);
        expect(certificate.documentText).toBe(DOCUMENT);
        expect(certificate.digest).toBe(createHash('sha256').update(XML, 'utf8').digest('hex'));
        expect(certificate.text).toBe(XML);
        expect(PTB_DCC_SCHEMA_VERSION).toBe('3.4.0-rc.4');

        const [signature] = certificate.signatures;
        expect(certificate.signatures).toHaveLength(1);
        expect(defined(signature).number).toBe(1);
        expect(defined(signature).signatureMethod).toBe('http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256');

        const keys = certificate.verify(PUBLISHED, AT);
        expect(keys.map(key => key.id)).toEqual([LAB_KEY_ID]);
        expect(toBase64(defined(subjectPublicKeyInfoOf(defined(keys[0]).key)))).toBe(toBase64(defined(signature).publicKey));

        expect(qiDigitalLaboratoryIds([], [XML])).toEqual(['EM-LAB']);
        expect(qiDigitalLaboratoryIds([], ['no XML'])).toEqual([]);
    });

    it('preserves trailing XML whitespace but refuses a non-breaking space outside the root', () => {
        const text = XML + ' \t\r\n';
        expect(PTBCalibrationCertificate.parse(text).text).toBe(text);
        expect(refusal(() => PTBCalibrationCertificate.parse(XML + '\u00A0'))).toMatch(
            /^The XML calibration certificate is no well-formed XML!: /u,
        );
    });

    it('refuses what it cannot read, in the words of WWCP_POI3', () => {
        const parsed = (xml: string): string => refusal(() => PTBCalibrationCertificate.parse(xml));

        expect(parsed(`\uFEFF${XML}`)).toBe('The XML calibration certificate must not begin with a byte order mark!');
        expect(
            parsed(XML.replace('encoding="utf-8"', 'encoding="ISO-8859-1"').replace('encoding="UTF-8"', 'encoding="ISO-8859-1"')),
        ).toBe('The XML calibration certificate must be encoded in UTF-8!');
        expect(parsed('<dcc:digitalCalibrationCertificate')).toMatch(
            /^The XML calibration certificate is no well-formed XML!: /u,
        );
        expect(parsed(XML.replace('<dcc:administrativeData>', '<?wwcp note?><dcc:administrativeData>'))).toBe(
            'The XML calibration certificate is no well-formed XML!: it must not hold processing instructions',
        );
        expect(parsed('<other/>')).toBe('The XML calibration certificate is no digital calibration certificate of the PTB!');
        expect(parsed(XML.replace(`schemaVersion="${PTB_DCC_SCHEMA_VERSION}"`, 'schemaVersion="3.3.0"'))).toBe(
            `The XML calibration certificate must have the schema version '${PTB_DCC_SCHEMA_VERSION}'!`,
        );
        expect(parsed(XML.replace('<dcc:issueDate>', '<dcc:unknown/><dcc:issueDate>'))).toMatch(
            new RegExp(
                `^The XML calibration certificate is not valid against the DCC ${PTB_DCC_SCHEMA_VERSION.replace(/\./gu, '\\.')} schema!`,
                'u',
            ),
        );
        expect(parsed(unsigned())).toBe(
            "The XML calibration certificate 'DCC-2026-0815' must be signed by one or two signatures of its root element!",
        );
    });

    it('refuses it changed after it was signed, or signed by a key none of EM-LAB', async () => {
        const changed = XML.replace('<si:value>-0.21</si:value>', '<si:value>-0.12</si:value>');
        expect(changed).not.toBe(XML);
        expect(refusal(() => PTBCalibrationCertificate.parse(changed).verify(PUBLISHED, AT))).toBe(
            `The signature 1 of ${DOCUMENT} is invalid!`,
        );

        const foreign = await signedBy(unsigned(), FIRST.signing);
        expect(refusal(() => PTBCalibrationCertificate.parse(foreign).verify(PUBLISHED, AT))).toBe(
            `The public key of the signature 1 of ${DOCUMENT} is no signing key of the calibration laboratory 'EM-LAB'!`,
        );

        expect(refusal(() => PTBCalibrationCertificate.parse(XML).verify(RoamingNetwork.parse(withoutLaboratories()), AT))).toBe(
            `The calibration laboratory 'EM-LAB' of ${DOCUMENT} is not one of the roaming network 'QA'!`,
        );
    });

    it('takes one or two signatures of its laboratory, each by a key of its own, of the usage, valid on the issue day and now', async () => {
        const qa = network();
        const one = await signedBy(unsigned(), FIRST.signing);
        expect(
            PTBCalibrationCertificate.parse(one)
                .verify(qa, AT)
                .map(key => key.id),
        ).toEqual([FIRST.id]);

        const two = await signedBy(unsigned(), FIRST.signing, SECOND.signing);
        const certificate = PTBCalibrationCertificate.parse(two);
        expect(certificate.signatures.map(signature => signature.number)).toEqual([1, 2]);
        expect(certificate.verify(qa, AT).map(key => key.id)).toEqual([FIRST.id, SECOND.id]);

        const twice = await signedBy(unsigned(), FIRST.signing, FIRST.signing);
        expect(refusal(() => PTBCalibrationCertificate.parse(twice).verify(qa, AT))).toBe(
            `The signatures of ${DOCUMENT} must be made by two different keys!`,
        );

        expect(refusal(() => PTBCalibrationCertificate.parse(one).verify(network(['party']), AT))).toBe(
            `The signing key '${FIRST.id}' of the calibration laboratory 'EM-LAB' may not sign 'calibrationCertificates', only 'party'!`,
        );

        expect(
            refusal(() =>
                PTBCalibrationCertificate.parse(one).verify(
                    network(undefined, '2026-12-20T12:00:00.000Z'),
                    Date.parse('2026-12-20T06:00:00.000Z'),
                ),
            ),
        ).toBe(
            `The signing key '${FIRST.id}' of the calibration laboratory 'EM-LAB' is not valid on the whole issue date 2026-12-20 of ${DOCUMENT}!`,
        );

        expect(
            refusal(() =>
                PTBCalibrationCertificate.parse(one).verify(
                    network(undefined, '2027-12-20T00:00:00.000Z'),
                    '2028-01-01T00:00:00.000Z',
                ),
            ),
        ).toBe(`The signing key '${FIRST.id}' of the calibration laboratory 'EM-LAB' is not valid at 2028-01-01T00:00:00.000Z!`);
    });

    it('checks the accreditation of its laboratory on the day of issue, unless not asked to', async () => {
        const other = await signedBy(
            unsigned(xml => xml.replace(/D-K-12345-01-00/gu, 'D-K-99999-01-00')),
            FIRST.signing,
        );
        const certificate = PTBCalibrationCertificate.parse(other);

        expect(refusal(() => certificate.verify(network(), AT))).toBe(
            `The calibration laboratory code 'D-K-99999-01-00' of ${DOCUMENT} is no accreditation of the calibration laboratory 'EM-LAB' for an energy meter valid on 2026-12-20!`,
        );
        // The code it gives is always checked.
        expect(refusal(() => certificate.verify(network(), AT, false))).toBe(
            `The calibration laboratory code 'D-K-99999-01-00' of ${DOCUMENT} is no accreditation of the calibration laboratory 'EM-LAB' for an energy meter valid on 2026-12-20!`,
        );

        // Without a code: an accreditation for its item asked for, unless not asked to.
        const withoutCode = PTBCalibrationCertificate.parse(
            await signedBy(
                unsigned(xml => xml.replace(/\s*<dcc:calibrationLaboratoryCode>[^<]*<\/dcc:calibrationLaboratoryCode>/u, '')),
                FIRST.signing,
            ),
        );
        expect(withoutCode.calibrationLaboratoryCode).toBeUndefined();
        expect(withoutCode.verify(network(), AT).map(key => key.id)).toEqual([FIRST.id]);

        const forStations = network(undefined, undefined, ['ChargingStation']);
        expect(refusal(() => withoutCode.verify(forStations, AT))).toBe(
            `The calibration laboratory 'EM-LAB' names no accreditation for an energy meter valid on 2026-12-20!`,
        );
        expect(withoutCode.verify(forStations, AT, false).map(key => key.id)).toEqual([FIRST.id]);
        const trace = new VerificationTrace();
        expect(
            verifyQIDigitalBundle(
                {
                    network: forStations,
                    documents: [],
                    xmlDocuments: [withoutCode.text],
                    at: AT,
                    policy: { requireAccreditedCalibration: false },
                },
                trace,
            ).complianceLevel,
        ).toBe('calibrated');
        expect(trace.steps[0]?.children).toContainEqual(
            expect.objectContaining({ id: 'qi.ptb.accreditation', result: 'ignored' }),
        );
    });
});

describe('The XML calibration certificate of the PTB in a QI-Digital bundle', () => {
    it('counts as a calibration certificate of its item, after the JSON documents', () => {
        const alone = verifyQIDigitalBundle({ network: PUBLISHED, documents: [], xmlDocuments: [XML], at: AT });
        expect(alone.complianceLevel).toBe('calibrated');
        expect(alone.ptbCalibrationCertificates.map(certificate => certificate.id)).toEqual(['DCC-2026-0815']);
        expect(alone.documents).toEqual([
            expect.objectContaining({
                kind: 'ptbCalibrationCertificate',
                id: 'DCC-2026-0815',
                issuerId: 'EM-LAB',
                keyId: LAB_KEY_ID,
                keyIds: [LAB_KEY_ID],
                algorithm: 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256',
                signedAt: ISSUED,
                validUntil: DUE,
            }),
        ]);
        expect(alone.validUntil).toBe(DUE);

        // Not due for recalibration asked: valid as long as its key.
        const notDue = verifyQIDigitalBundle({
            network: PUBLISHED,
            documents: [],
            xmlDocuments: [XML],
            at: AT,
            policy: { requireNotDueForRecalibration: false },
        });
        expect(notDue.validUntil).toBe(Date.parse('2036-12-20T20:11:55.015Z'));

        const full = verifyQIDigitalBundle({
            network: PUBLISHED,
            documents: documentsOfA14,
            xmlDocuments: [XML],
            at: AT,
            evseId: 'DE*GEF*E2*1',
        });
        expect(full.complianceLevel).toBe('full-metrological-chain');
        expect(full.targetItem?.text).toBe("energy meter 'DE*GEF*M2*1'");
        expect(full.documents.map(entry => entry.kind)).toEqual([
            'certificateOfConformity',
            'certificateOfConformity',
            'declarationOfConformity',
            'calibrationCertificate',
            'ptbCalibrationCertificate',
        ]);
    });

    it('refuses it revoked, due for recalibration, given twice or for another item', () => {
        expect(
            refusal(() =>
                verifyQIDigitalBundle({
                    network: PUBLISHED,
                    documents: [],
                    xmlDocuments: [XML],
                    at: AT,
                    policy: { revocations: [{ keyId: LAB_KEY_ID, invalidFrom: ISSUED }] },
                }),
            ),
        ).toBe(`The signing key '${LAB_KEY_ID}' of the calibration laboratory 'EM-LAB' has been revoked!`);

        expect(refusal(() => verifyQIDigitalBundle({ network: PUBLISHED, documents: [], xmlDocuments: [XML], at: DUE }))).toBe(
            `The XML calibration certificate 'DCC-2026-0815' is due for recalibration at 2034-12-20T00:00:00.000Z!`,
        );

        expect(
            refusal(() => verifyQIDigitalBundle({ network: PUBLISHED, documents: [], xmlDocuments: [XML, XML], at: AT })),
        ).toBe("Duplicate QI-Digital XML calibration certificate 'DCC-2026-0815' in bundle!");

        expect(
            refusal(() =>
                verifyQIDigitalBundle({ network: PUBLISHED, documents: [], xmlDocuments: [XML], at: AT, evseId: 'DE*GEF*E1*1' }),
            ),
        ).toBe(
            "The XML calibration certificate 'DCC-2026-0815' is for the energy meter 'DE*GEF*M2*1', not for the energy meter 'DE*GEF*M1*1'!",
        );

        expect(refusal(() => verifyQIDigitalBundle({ network: PUBLISHED, documents: [], xmlDocuments: [], at: AT }))).toBe(
            'A QI-Digital bundle requires at least one document!',
        );
    });

    it('refuses one failing a stated conformity check, unless not asked to', async () => {
        const failing = await signedBy(
            unsigned(xml => xml.replace('<dcc:conformity>pass</dcc:conformity>', '<dcc:conformity>fail</dcc:conformity>')),
            FIRST.signing,
        );
        expect(PTBCalibrationCertificate.parse(failing).passes).toBe(false);

        expect(refusal(() => verifyQIDigitalBundle({ network: network(), documents: [], xmlDocuments: [failing], at: AT }))).toBe(
            `The XML calibration certificate 'DCC-2026-0815' does not pass all stated conformity checks!`,
        );

        const taken = verifyQIDigitalBundle({
            network: network(),
            documents: [],
            xmlDocuments: [failing],
            at: AT,
            policy: { requirePassingCalibration: false, requireAccreditedCalibration: true },
        });
        expect(taken.documents.map(entry => entry.keyIds)).toEqual([[FIRST.id]]);
    });
});

const request = { network: PUBLISHED, documents: [], xmlDocuments: [XML], at: AT };
const issueEnd = ISSUED + 86_400_000 - 1;

function rejected(input: VerifyQIDigitalBundleRequest, step: VerificationStepId, reasonCode: POIErrorCode): void {
    const trace = new VerificationTrace();
    const result = check(() => verifyQIDigitalBundle(input, trace));
    expect(result).toMatchObject({ ok: false, reasonCode });
    expect(trace.steps[0]).toMatchObject({ id: 'qi.bundle', result: 'invalid', reasonCode });
    expect(trace.steps[0]?.children?.at(-1)).toMatchObject({ id: step, result: 'invalid', reasonCode });
}

describe('PTB DCC audit decisions', () => {
    it('binds the frozen A17 digest to the signer, equipment and policy decisions without retaining XML', () => {
        const trace = new VerificationTrace();
        const digest = 'ccb36b787e6825a6902e18e5fcdc71281ea73c7ee0f1eb0cbbb6cae7457a2ef8';
        const bundle = verifyQIDigitalBundle({ ...request, evseId: 'DE*GEF*E2*1', documents: documentsOfA14.slice(0, 3) }, trace);
        expect(bundle.complianceLevel).toBe('full-metrological-chain');
        expect(bundle.documents.at(-1)?.digest).toBe(digest);
        const steps = defined(trace.steps[0]?.children);
        const xml = steps.filter(step => step.requirement === 'A17');
        expect(xml.map(step => step.id)).toEqual([
            'qi.ptb.parse',
            'qi.ptb.laboratory',
            'qi.ptb.signature',
            'qi.ptb.accreditation',
            'qi.ptb.item',
            'qi.ptb.revocation',
            'qi.ptb.conformity',
            'qi.ptb.recalibration',
        ]);
        for (const step of xml) expect(step).toMatchObject({ inputDigest: digest, result: 'valid', signedAt: ISSUED });
        expect(xml[2]).toMatchObject({ keyId: LAB_KEY_ID, evaluatedAt: Date.parse(AT) });
        expect(steps.at(-1)).toMatchObject({ id: 'qi.target', result: 'valid', counted: 1 });
        expect(JSON.stringify(trace)).not.toMatch(/<dcc:|<Signature|ACM-2026-002-1|hpgb1f8pb5sF/u);
    });

    it('rejects invalid XML, schema drift and duplicate document IDs before accepting a bundle', () => {
        for (const xml of [
            '<bad>',
            XML.replace(PTB_DCC_SCHEMA_VERSION, '3.3.0'),
            XML.replace('<dcc:issueDate>', '<dcc:unknown/><dcc:issueDate>'),
        ])
            rejected({ ...request, xmlDocuments: [xml] }, 'qi.ptb.parse', 'QI_DOCUMENT_INVALID');
        rejected(
            { ...request, xmlDocuments: [XML, XML.replace('DCC-2026-0815', 'dcc-2026-0815')] },
            'qi.ptb.parse',
            'QI_DOCUMENT_INVALID',
        );
    });

    it('requires unambiguous laboratory and item references and consistent performance dates', () => {
        const cases = [
            [XML.replace('wwcp_calibrationLaboratoryId', 'wwcp_other'), 'must name its calibration laboratory exactly once'],
            [XML.replace('wwcp_energyMeterId', 'wwcp_other'), 'must name its item by exactly one'],
            [XML.replace('wwcp_serialNumber', 'wwcp_chargingStationId'), 'must name its item by exactly one'],
            [XML.replace('wwcp_serialNumber', 'wwcp_energyMeterId'), 'more than once'],
            [XML.replace('<dcc:issueDate>2026-12-20', '<dcc:issueDate>2026-12-19'), 'must not be before'],
            [XML.replace('2034-12-20', '2026-12-20'), 'must be after'],
            [XML.replace('refType="basic_conformity"', 'refType="wwcp_recalibrationDue"'), 'more than one recalibration'],
            [XML.replace('<dcc:date>2034-12-20</dcc:date>', ''), 'must give its date'],
        ] as const;
        for (const [xml, message] of cases) {
            expect(() => PTBCalibrationCertificate.parse(xml), message).toThrow(message);
            rejected({ ...request, xmlDocuments: [xml] }, 'qi.ptb.parse', 'QI_DOCUMENT_INVALID');
        }
    });

    it('rejects partial references, unsupported transforms, ambiguous keys and mismatched digest methods', () => {
        for (const xml of [
            XML.replace('URI=""', 'URI="#part"'),
            XML.replace('xml-exc-c14n#', 'other#'),
            XML.replace('#enveloped-signature', '#other'),
            XML.replace('xmlenc#sha256', 'xmlenc#sha512'),
            XML.replace('ecdsa-sha256', 'unknown-method'),
            XML.replace('<KeyInfo>', '<KeyInfo><KeyName>extra</KeyName>'),
            XML.replace(/<KeyInfo>.*<\/KeyInfo>/u, '<KeyInfo><KeyName>unknown</KeyName></KeyInfo>'),
        ])
            rejected({ ...request, xmlDocuments: [xml] }, 'qi.ptb.parse', 'QI_DOCUMENT_INVALID');
    });

    it('matches RSAKeyValue and DER to the same authorized laboratory key', async () => {
        const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
        const jwk = publicKey.export({ format: 'jwk' });
        const n = Buffer.from(defined(jwk.n), 'base64url');
        const e = Buffer.from(defined(jwk.e), 'base64url');
        const key = CoseKey.fromRsaPublicKey(n, e);
        const id = toHex(key.thumbprint('sha256'));
        const qa = network(undefined, undefined, undefined, {}, { id, key: toBase64(key.toBytes()) });
        const signed = await signedBy(unsigned(), {
            algorithm: DCCSignatureAlgorithm.RSA_SHA256,
            exportSubjectPublicKeyInfo: () => new Uint8Array(publicKey.export({ format: 'der', type: 'spki' })),
            sign: async message => Promise.resolve(sign('sha256', message, privateKey)),
            verify: async (message, signature) => Promise.resolve(verify('sha256', message, publicKey, signature)),
        });
        const value =
            '<KeyValue><RSAKeyValue><Modulus>' +
            toBase64(n) +
            '</Modulus><Exponent>' +
            toBase64(e) +
            '</Exponent></RSAKeyValue></KeyValue>';
        const der =
            '<dsig11:DEREncodedKeyValue xmlns:dsig11="http://www.w3.org/2009/xmldsig11#">' +
            toBase64(publicKey.export({ format: 'der', type: 'spki' })) +
            '</dsig11:DEREncodedKeyValue>';
        const withKey = (info: string): string => signed.replace(/<KeyInfo>.*<\/KeyInfo>/u, '<KeyInfo>' + info + '</KeyInfo>');
        expect(withKey(value)).not.toBe(withKey(der));
        for (const info of [value, der])
            expect(
                PTBCalibrationCertificate.parse(withKey(info))
                    .verify(qa, AT)
                    .map(signer => signer.id),
            ).toEqual([id]);
        rejected(
            { ...request, network: qa, xmlDocuments: [withKey(value.replace(toBase64(n), 'AA=='))] },
            'qi.ptb.parse',
            'QI_DOCUMENT_INVALID',
        );
        rejected(
            { ...request, network: qa, xmlDocuments: [withKey(value).replace('rsa-sha256', 'ecdsa-sha256')] },
            'qi.ptb.signature',
            'SIGNATURE_KEY_MISMATCH',
        );
    });

    it('distinguishes an unknown laboratory, unauthorized signer and invalid signed content', async () => {
        rejected({ ...request, xmlDocuments: [XML.replace('>EM-LAB<', '>EM LAB<')] }, 'qi.ptb.laboratory', 'QI_DOCUMENT_INVALID');
        rejected(
            { ...request, network: RoamingNetwork.parse(withoutLaboratories()) },
            'qi.ptb.laboratory',
            'QI_DOCUMENT_INVALID',
        );
        const signed = await signedBy(unsigned(), FIRST.signing);
        rejected({ ...request, xmlDocuments: [signed] }, 'qi.ptb.signature', 'SIGNATURE_KEY_MISMATCH');
        rejected(
            { ...request, network: network(['party']), xmlDocuments: [signed] },
            'qi.ptb.signature',
            'SIGNATURE_KEY_MISMATCH',
        );
        rejected({ ...request, xmlDocuments: [XML.replace('>-0.21<', '>-0.12<')] }, 'qi.ptb.signature', 'SIGNATURE_INVALID');
        rejected(
            { ...request, xmlDocuments: [XML.replace('<SignatureValue>h', '<SignatureValue>A')] },
            'qi.ptb.signature',
            'SIGNATURE_INVALID',
        );
    });

    it('requires accreditation through the last millisecond of the issue day when a code is named despite optional accreditation', () => {
        const bounded = (validity: { validFrom?: string; validUntil?: string }): RoamingNetwork =>
            network(undefined, undefined, undefined, validity);
        const exact = bounded({ validFrom: new Date(ISSUED).toISOString(), validUntil: new Date(issueEnd).toISOString() });
        expect(verifyQIDigitalBundle({ ...request, network: exact }).complianceLevel).toBe('calibrated');
        for (const qa of [
            bounded({ validFrom: new Date(ISSUED + 1).toISOString() }),
            bounded({ validUntil: new Date(issueEnd - 1).toISOString() }),
        ])
            rejected(
                { ...request, network: qa, policy: { requireAccreditedCalibration: false } },
                'qi.ptb.accreditation',
                'QI_DOCUMENT_INVALID',
            );
    });

    it('separates a signed serial mismatch from a different selected EVSE', async () => {
        const signed = await signedBy(
            unsigned(xml => xml.replace('ACM-2026-002-1', 'ACM-2026-002-2')),
            FIRST.signing,
        );
        rejected({ ...request, network: network(), xmlDocuments: [signed] }, 'qi.ptb.item', 'INVALID_DATA');
        rejected({ ...request, evseId: 'DE*GEF*E1*1' }, 'qi.target', 'QI_TARGET_MISMATCH');
    });

    it('checks both signers at the later of issue day end and evaluation time', async () => {
        const signed = await signedBy(unsigned(), FIRST.signing, SECOND.signing);
        const input = { ...request, network: network(), xmlDocuments: [signed] };
        for (const at of [Date.parse(AT), issueEnd + 5000]) {
            const cutoff = Math.max(at, issueEnd);
            const policy = (invalidFrom: number): { revocations: { keyId: string; invalidFrom: number }[] } => ({
                revocations: [{ keyId: SECOND.id, invalidFrom }],
            });
            const trace = new VerificationTrace();
            const result = verifyQIDigitalBundle({ ...input, at, policy: policy(cutoff + 1) }, trace);
            expect(result.documents[0]?.keyIds).toEqual([FIRST.id, SECOND.id]);
            for (const id of ['qi.ptb.signature', 'qi.ptb.revocation'])
                expect(trace.steps[0]?.children?.filter(step => step.id === id).map(step => step.keyId)).toEqual([
                    FIRST.id,
                    SECOND.id,
                ]);
            rejected({ ...input, at, policy: policy(cutoff) }, 'qi.ptb.revocation', 'KEY_REVOKED');
        }
    });

    it('applies the exact recalibration boundary and records absence of a due date', async () => {
        expect(verifyQIDigitalBundle({ ...request, at: DUE - 1 }).validUntil).toBe(DUE);
        rejected({ ...request, at: DUE }, 'qi.ptb.recalibration', 'CALIBRATION_EXPIRED');
        const signed = await signedBy(
            unsigned(xml => xml.replace('wwcp_recalibrationDue', 'wwcp_other')),
            FIRST.signing,
        );
        const trace = new VerificationTrace();
        const result = verifyQIDigitalBundle({ ...request, network: network(), xmlDocuments: [signed] }, trace);
        expect(result.validUntil).toBe(Date.parse('2036-12-20T00:00:00.000Z'));
        expect(trace.steps[0]?.children).toContainEqual(
            expect.objectContaining({ id: 'qi.ptb.recalibration', result: 'not-applicable' }),
        );
    });

    it('retains failed and overdue findings under waivers without granting a full chain', async () => {
        const failed = await signedBy(
            unsigned(xml => xml.replace('>pass<', '>fail<').replace('2034-12-20', '2026-12-21')),
            FIRST.signing,
        );
        const input = {
            ...request,
            network: network(),
            documents: documentsOfA14,
            xmlDocuments: [failed],
            at: Date.parse('2026-12-21T00:00:00Z'),
        };
        rejected(input, 'qi.ptb.conformity', 'CALIBRATION_FAILED');
        rejected({ ...input, policy: { requirePassingCalibration: false } }, 'qi.ptb.recalibration', 'CALIBRATION_EXPIRED');
        const trace = new VerificationTrace();
        const result = verifyQIDigitalBundle(
            { ...input, policy: { requirePassingCalibration: false, requireNotDueForRecalibration: false } },
            trace,
        );
        expect(result.complianceLevel).toBe('conformity-assessed');
        expect(trace.steps[0]?.children?.filter(step => step.result === 'ignored').map(step => step.reasonCode)).toEqual([
            'CALIBRATION_FAILED',
            'CALIBRATION_EXPIRED',
        ]);
    });
});

/** QA of the run without its calibration laboratories. */
function withoutLaboratories(): JSONObject {
    const json = clone(readJSON('published/QA.json') as JSONObject);
    delete json['eTags'];
    delete json['calibrationLaboratories'];
    return json;
}
