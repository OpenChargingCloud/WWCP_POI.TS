import { createHash, createPrivateKey, sign } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { AT, asText, defined, readJSON, readText } from './helpers.ts';
import { specification } from './conformance.ts';

import { RoamingNetwork } from '../src/network/roamingNetwork.ts';
import { canonicalJSON, canonicalJSONBytes } from '../src/json/canonical.ts';
import { parseJSON } from '../src/json/parse.ts';
import { clone, without, type JSONObject, type JSONValue } from '../src/json/value.ts';
import type { QIDigitalDocument } from '../src/qidigital/document.ts';
import { DigitalCalibrationCertificate } from '../src/qidigital/calibrationCertificate.ts';
import { DigitalCertificateOfConformity, approvesQualitySystem } from '../src/qidigital/certificateOfConformity.ts';
import { DigitalDeclarationOfConformity } from '../src/qidigital/declarationOfConformity.ts';
import { QIDigitalItem, QIDigitalManufacturer, QIDigitalModel, QIDigitalQuantity } from '../src/qidigital/parts.ts';
import type { Checked, VerifiedQIDigitalBundle } from '../src/index.ts';
import {
    check,
    createVerificationReport,
    replayVerificationReport,
    VerificationTrace,
    POIClient,
    parseQIDigitalDocument,
    qiDigitalBodyIds,
    qiDigitalLaboratoryIds,
    verifyChargingStation,
    verifyQIDigitalBundle,
} from '../src/index.ts';
import { etagToJSON } from '../src/etags.ts';
import { auditPath, leafHash } from '../src/merkle.ts';
import { skeleton, type TreeNodeKind } from '../src/network/tree.ts';
import { PROOF_CONTEXT } from '../src/proofs/stationProof.ts';
import { TrustAnchor } from '../src/proofs/trustAnchor.ts';

// The QI-Digital documents of WWCP_POI (QIDigitalTests.cs, example A14), a proof of concept: the papers of the meter of
// DE*GEF*E2*1, an SM-3 of SAALE, checked against QA. First as WWCP_POI signed them in example A14 of the frozen run, against
// QA as it published it; then, to change them at will, signed here with the Ed25519 keys of section 6, whose private seeds
// the specification gives, against QA of the run with the PTB, SAALE and the calibration laboratory EM-LAB holding those
// keys instead of their own.

const T0 = AT;

/** A key of section 6 with its private seed. */
const key = (keyId: string): { id: string; cose: string; seed: string } => {
    const vector = defined(
        specification.signatures.find(signature => signature.keyId.startsWith(keyId)),
        `The key ${keyId} of section 6`,
    );
    return { id: vector.keyId, cose: vector.coseKey, seed: defined(vector.privateSeed, `The private seed of ${keyId}`) };
};

const PTB_CERTIFICATES = key('06c3b3e2');
const PTB_PARTY = key('ea671729');
const SAALE_MODELS = key('1ef48003');
const LAB_CERTIFICATES = key('8cb46c0f');
const FOREIGN = key('a287cebc');

type Key = ReturnType<typeof key>;

/** An Ed25519 signature by the given private seed, in Base64. */
const signedBy = (seed: string, bytes: Uint8Array): string =>
    sign(
        null,
        bytes,
        createPrivateKey({
            key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(seed, 'hex')]),
            format: 'der',
            type: 'pkcs8',
        }),
    ).toString('base64');

/** A signing key of a party as the content holds it. */
const signingKey = (signer: Key, usage: string, notAfter?: string): JSONObject => ({
    '@id': signer.id,
    key: signer.cose,
    ...(notAfter === undefined ? {} : { notAfter }),
    usages: [usage],
});

const byId = (left: JSONObject, right: JSONObject): number => (asText(left['@id']) < asText(right['@id']) ? -1 : 1);

/**
 * QA of the run: the PTB with a key for certificates and one for itself, SAALE with one for its models, EM-LAB with one
 * for its calibration certificates and accredited for charging stations and energy meters; the charging station DE*GEF*S2 with the given serial number, which QA does not give it, or none.
 */
function network(ptbCertificatesNotAfter?: string, s2SerialNumber: string | null = 'GD-AC44-0002'): RoamingNetwork {
    const json = clone(readJSON('published/QA.json') as JSONObject);
    delete json['eTags'];

    if (s2SerialNumber !== null) {
        const gef = defined((json['chargingStationOperators'] as JSONObject[]).find(operator => operator['@id'] === 'DE*GEF'));
        const stations = (gef['chargingPools'] as JSONObject[]).flatMap(pool => pool['chargingStations'] as JSONObject[]);
        defined(stations.find(station => station['@id'] === 'DE*GEF*S2'))['serialNumber'] = s2SerialNumber;
    }

    const bodies = json['conformityAssessmentBodies'] as JSONObject[];
    const ptb = defined(bodies.find(body => body['@id'] === 'PTB'));
    ptb['signingKeys'] = [
        signingKey(PTB_CERTIFICATES, 'certificates', ptbCertificatesNotAfter),
        signingKey(PTB_PARTY, 'party'),
    ].sort(byId);

    const lab = defined((json['calibrationLaboratories'] as JSONObject[]).find(laboratory => laboratory['@id'] === 'EM-LAB'));
    lab['signingKeys'] = [signingKey(LAB_CERTIFICATES, 'calibrationCertificates')];
    // Accredited for charging stations too, so that it may calibrate them here.
    for (const accreditation of lab['accreditations'] as JSONObject[])
        accreditation['itemTypes'] = ['ChargingStation', 'EnergyMeter'];

    const saale = defined(
        (json['energyMeterManufacturers'] as JSONObject[]).find(manufacturer => manufacturer['@id'] === 'SAALE'),
    );
    saale['signingKeys'] = [signingKey(SAALE_MODELS, 'models')];

    return RoamingNetwork.parse(json);
}

const qa = network();

/** The given document signed by the given key at T0, as WWCP_POI signs it: its signature input without the value. */
function signed(json: JSONObject, signer: Key, parse: (json: JSONValue) => QIDigitalDocument, signedAt = T0): JSONObject {
    const draft: JSONObject = { ...json, signature: { signedAt, algorithm: 'Ed25519', keyId: signer.id, value: 'AA==' } };
    return {
        ...draft,
        signature: {
            signedAt,
            algorithm: 'Ed25519',
            keyId: signer.id,
            value: signedBy(signer.seed, parse(draft).signingBytes()),
        },
    };
}

const parseDCoC = (json: JSONValue): DigitalCertificateOfConformity => DigitalCertificateOfConformity.parse(json);
const parseDDoC = (json: JSONValue): DigitalDeclarationOfConformity => DigitalDeclarationOfConformity.parse(json);
const parseDCC = (json: JSONValue): DigitalCalibrationCertificate => DigitalCalibrationCertificate.parse(json);

// The papers of the meter, as example A14 makes them.

const MODEL = {
    type: 'EnergyMeterModel',
    manufacturerId: 'SAALE',
    modelId: 'SM-3',
    hardwareRevisions: ['1.4'],
    firmwareVersions: ['1.0.7'],
};
const MID = { name: 'MID', act: 'Directive 2014/32/EU' };

const typeExaminationJSON = (more: JSONObject = {}): JSONObject => ({
    '@context': DigitalCertificateOfConformity.CONTEXT,
    '@id': 'DE-26-M-PTB-0108',
    revision: 0,
    module: 'B',
    legislation: MID,
    conformityAssessmentBodyId: 'PTB',
    notifiedBodyNumber: '0102',
    model: MODEL,
    validFrom: '2026-10-26T00:00:00.000Z',
    validUntil: '2036-10-26T00:00:00.000Z',
    standards: [{ reference: 'EN 50470-1:2006' }, { reference: 'EN 50470-3:2022' }],
    characteristics: [
        { refType: 'mid_maximumCurrent', value: 63, unit: '\\ampere' },
        { refType: 'mid_transitionalCurrent', value: parseJSON('0.5'), unit: '\\ampere' },
        { refType: 'mid_minimumCurrent', value: parseJSON('0.25'), unit: '\\ampere' },
        { refType: 'mid_referenceVoltage', value: 230, unit: '\\volt' },
    ],
    conclusion: {
        en: 'The type SM-3 meets the essential requirements of the MID, Annex I and Annex V (MI-003), accuracy class B.',
    },
    conditions: [{ en: 'Sealed as the annex of this certificate shows.' }],
    documentURL: 'https://www.ptb.example/certificates/DE-26-M-PTB-0108.pdf',
    ...more,
});

const qualitySystemJSON = (more: JSONObject = {}): JSONObject => ({
    '@context': DigitalCertificateOfConformity.CONTEXT,
    '@id': 'DE-26-QS-PTB-0042',
    revision: 0,
    module: 'D',
    legislation: MID,
    conformityAssessmentBodyId: 'PTB',
    notifiedBodyNumber: '0102',
    manufacturer: { type: 'EnergyMeterManufacturer', manufacturerId: 'SAALE', scope: ['MI-003'] },
    validFrom: '2026-10-26T00:00:00.000Z',
    validUntil: '2029-10-26T00:00:00.000Z',
    conclusion: { en: 'The quality system of SAALE meets the MID, Annex II, module D, for MI-003.' },
    conditions: [{ en: 'Subject to the surveillance of the notified body.' }],
    ...more,
});

const declarationJSON = (more: JSONObject = {}): JSONObject => ({
    '@context': DigitalDeclarationOfConformity.CONTEXT,
    '@id': 'DoC-SM-3-2026-01',
    model: MODEL,
    legislations: [MID, { name: 'EMC', act: 'Directive 2014/30/EU' }, { name: 'RoHS', act: 'Directive 2011/65/EU' }],
    standards: [{ reference: 'EN 50470-1:2006' }, { reference: 'EN 50470-3:2022' }],
    notifiedBodies: [
        {
            conformityAssessmentBodyId: 'PTB',
            notifiedBodyNumber: '0102',
            module: 'B',
            certificateId: 'DE-26-M-PTB-0108',
            intervention: { en: 'Performed the EU-type examination and issued the EU-type examination certificate' },
        },
        {
            conformityAssessmentBodyId: 'PTB',
            notifiedBodyNumber: '0102',
            module: 'D',
            certificateId: 'DE-26-QS-PTB-0042',
            intervention: { en: 'Approved the quality system of the manufacturer and surveils it' },
        },
    ],
    additionalInformation: { en: 'Accuracy class B, three-phase, 3 x 230/400 V, 0.25 to 63 A.' },
    placeOfIssue: 'Halle (Saale)',
    signatory: { name: 'Jane Doe', role: 'Managing director' },
    ...more,
});

/** The error of the active energy at a current, with its expanded uncertainty and the maximum permissible error of class B. */
const loadPoint = (
    name: string,
    current: string,
    error: string,
    maxPermissibleError: string,
    conformity = 'Pass',
): JSONObject => ({
    name: { en: name },
    refType: 'basic_calibrationPoint',
    quantities: [
        { refType: 'basic_nominalValue', value: parseJSON(current), unit: '\\ampere' },
        {
            refType: 'basic_measurementError',
            value: parseJSON(error),
            unit: '\\percent',
            expandedUncertainty: parseJSON('0.08'),
            coverageFactor: 2,
            coverageProbability: parseJSON('0.95'),
            toleranceLower: parseJSON('-' + maxPermissibleError),
            toleranceUpper: parseJSON(maxPermissibleError),
            conformity,
        },
    ],
});

const meterItem = {
    type: 'EnergyMeter',
    id: 'DE*GEF*M2*1',
    manufacturerId: 'SAALE',
    modelId: 'SM-3',
    serialNumber: 'ACM-2026-002-1',
    hardwareRevision: '1.4',
    firmwareVersion: '1.0.7',
};

const calibrationJSON = (more: JSONObject = {}): JSONObject => ({
    '@context': DigitalCalibrationCertificate.CONTEXT,
    '@id': 'DCC-2026-0815',
    countryCode: 'DE',
    calibrationLaboratoryId: 'EM-LAB',
    calibrationLaboratoryCode: 'D-K-12345-01-00',
    customer: 'GraphDefined Charging Solutions',
    orderNumber: 'PO-2026-0815',
    item: meterItem,
    beginPerformanceDate: '2026-10-25T21:58:00.000Z',
    endPerformanceDate: '2026-10-25T23:58:00.000Z',
    performanceLocation: 'Customer',
    respPersons: [
        { name: 'Dr. Erika Mustermann', role: 'Head of laboratory', mainSigner: true },
        { name: 'Max Mustermann', role: 'Calibration engineer' },
    ],
    statements: [
        {
            declaration: { en: 'The meter conforms to its accuracy class B.' },
            refType: 'basic_conformity',
            norm: 'EN 50470-3:2022',
            conformity: 'Pass',
        },
    ],
    measurementResults: [
        {
            name: { en: 'Measurement error of the active energy' },
            usedMethods: [{ reference: 'EN 50470-3:2022', title: { en: 'Accuracy test of static meters' } }],
            influenceConditions: [
                {
                    refType: 'basic_temperature',
                    value: parseJSON('23.1'),
                    unit: '\\degreecelsius',
                    expandedUncertainty: parseJSON('0.5'),
                    coverageFactor: 2,
                },
            ],
            results: [
                loadPoint('Imin', '0.25', '0.42', '1.5'),
                loadPoint('Itr', '0.5', '-0.18', '1.0'),
                loadPoint('Iref', '5', '0.06', '1.0'),
                loadPoint('Imax', '63', '-0.21', '1.0'),
            ],
        },
    ],
    recalibrationDue: '2034-10-26T00:58:00.000Z',
    ...more,
});

const typeExamination = (more?: JSONObject, signer = PTB_CERTIFICATES): DigitalCertificateOfConformity =>
    parseDCoC(signed(typeExaminationJSON(more), signer, parseDCoC));
const qualitySystem = (more?: JSONObject, signer = PTB_CERTIFICATES): DigitalCertificateOfConformity =>
    parseDCoC(signed(qualitySystemJSON(more), signer, parseDCoC));
const declaration = (more?: JSONObject, signer = SAALE_MODELS): DigitalDeclarationOfConformity =>
    parseDDoC(signed(declarationJSON(more), signer, parseDDoC));
const calibration = (more?: JSONObject, signer = LAB_CERTIFICATES): DigitalCalibrationCertificate =>
    parseDCC(signed(calibrationJSON(more), signer, parseDCC));

/** The effective energy meter of the given EVSE of QA, as it is at runtime. */
const meterOf = (evseId: string, network: RoamingNetwork = qa): JSONObject => {
    const pools = defined((network.effectiveContent['chargingStationOperators'] as JSONObject[])[0])[
        'chargingPools'
    ] as JSONObject[];
    const evses = pools
        .flatMap(pool => pool['chargingStations'] as JSONObject[])
        .flatMap(station => station['EVSEs'] as JSONObject[]);
    return defined(defined(evses.find(evse => evse['@id'] === evseId))['energyMeter'] as JSONObject | undefined);
};

describe('QI-Digital: the papers of a meter, as WWCP_POI signed them (example A14)', () => {
    // QA as example A14 published it, with EM-LAB; the documents as their issuers hand them out.
    const published = RoamingNetwork.parse(readJSON('published/QA.json'));
    const typeExamination = (): DigitalCertificateOfConformity =>
        DigitalCertificateOfConformity.parseText(readText('published/PTB-DE-26-M-PTB-0108.json'));
    const qualitySystem = (): DigitalCertificateOfConformity =>
        DigitalCertificateOfConformity.parseText(readText('published/PTB-DE-26-QS-PTB-0042.json'));
    const declaration = (): DigitalDeclarationOfConformity =>
        DigitalDeclarationOfConformity.parseText(readText('published/SAALE-DoC-SM-3-2026-01.json'));
    const calibration = (): DigitalCalibrationCertificate =>
        DigitalCalibrationCertificate.parseText(readText('published/EM-LAB-DCC-2026-0815.json'));

    it('checks each document against QA: signed by a key of its issuer that may sign it, valid at AT', () => {
        const dcoc = typeExamination();
        const qs = qualitySystem();
        const ddoc = declaration();
        const dcc = calibration();

        dcoc.verify(published, AT);
        qs.verify(published, AT);
        ddoc.verify(published, AT);
        dcc.verify(published, AT);

        // The PTB and EM-LAB sign with their ML-DSA keys for certificates, SAALE with its ECDSA key for its models.
        expect([dcoc, qs, ddoc, dcc].map(document => document.signature?.algorithm)).toEqual([
            'ML-DSA-65',
            'ML-DSA-65',
            'ES256',
            'ML-DSA-65',
        ]);
        expect(dcoc.model?.firmwareVersions).toEqual(['1.0.7']);
        expect(qs.manufacturer?.scope).toEqual(['MI-003']);
        expect(ddoc.notifiedBodies.map(body => `${body.certificateId ?? '-'} ${body.module ?? '-'}`)).toEqual([
            'DE-26-M-PTB-0108 B',
            'DE-26-QS-PTB-0042 D',
        ]);
        expect(dcc.passes).toBe(true);
        expect(dcc.mainSigner?.name).toBe('Dr. Erika Mustermann');
    });

    it('checks the declaration against the certificates it names, and both cover the meter as QA names it at runtime', () => {
        const dcc = calibration();

        declaration().verifyCertificate(typeExamination());
        declaration().verifyCertificate(qualitySystem());

        expect(dcc.item).toEqual(QIDigitalItem.ofEnergyMeter(meterOf('DE*GEF*E2*1', published)));
        expect(dcc.item.serialNumber).toBe('ACM-2026-002-1');

        typeExamination().cover(dcc.item);
        qualitySystem().cover(dcc.item);
    });

    it('writes each document again as WWCP_POI wrote it', () => {
        const writtenAgain = (file: string, parse: (text: string) => QIDigitalDocument): void => {
            expect(canonicalJSON(parse(readText(file)).toJSON())).toBe(canonicalJSON(readJSON(file)));
        };

        writtenAgain('published/PTB-DE-26-M-PTB-0108.json', text => DigitalCertificateOfConformity.parseText(text));
        writtenAgain('published/PTB-DE-26-QS-PTB-0042.json', text => DigitalCertificateOfConformity.parseText(text));
        writtenAgain('published/SAALE-DoC-SM-3-2026-01.json', text => DigitalDeclarationOfConformity.parseText(text));
        writtenAgain('published/EM-LAB-DCC-2026-0815.json', text => DigitalCalibrationCertificate.parseText(text));
    });

    it('refuses them changed, for another meter, or after the key of their issuer, in the words of WWCP_POI', () => {
        // As example A14 refuses them (csharp-output.log).
        const changed = readJSON('published/EM-LAB-DCC-2026-0815.json') as JSONObject;
        defined(
            (
                defined(((changed['measurementResults'] as JSONObject[])[0]?.['results'] as JSONObject[])[3])[
                    'quantities'
                ] as JSONObject[]
            )[1],
        )['value'] = parseJSON('-0.12');

        expect(() => {
            DigitalCalibrationCertificate.parse(changed).verify(published, AT);
        }).toThrow("The signature of the digital calibration certificate 'DCC-2026-0815' is invalid: The signature is invalid!");

        const dcMeter = QIDigitalItem.ofEnergyMeter(meterOf('DE*GEF*E1*1', published));
        expect(() => {
            typeExamination().cover(dcMeter);
        }).toThrow("The energy meter 'DE*GEF*M1*1' is no 'SM-3' of 'SAALE'!");
        expect(() => {
            qualitySystem().cover(dcMeter);
        }).toThrow("The energy meter 'DE*GEF*M1*1' is none of 'SAALE'!");

        // The signing keys of EM-LAB are valid for a year from example A14.
        const lab = defined(
            (published.content['calibrationLaboratories'] as JSONObject[]).find(laboratory => laboratory['@id'] === 'EM-LAB'),
        );
        const key = defined(
            (lab['signingKeys'] as JSONObject[]).find(signing =>
                (signing['usages'] as string[]).includes('calibrationCertificates'),
            ),
        );
        const end = Date.parse(asText(key['notAfter'])) + 1;

        expect(() => {
            calibration().verify(published, end);
        }).toThrow(
            `The signing key '${asText(key['@id'])}' of the calibration laboratory 'EM-LAB' is not valid at ${new Date(end).toISOString()}!`,
        );
    });
});

describe('QI-Digital: the papers of a meter (example A14)', () => {
    it('checks each document against the roaming network: signed by a key of its issuer that may sign it', () => {
        const dcoc = typeExamination();
        const qs = qualitySystem();
        const ddoc = declaration();
        const dcc = calibration();

        dcoc.verify(qa, T0);
        qs.verify(qa, T0);
        ddoc.verify(qa, T0);
        dcc.verify(qa, T0);

        expect(dcoc.documentText).toBe("the digital certificate of conformity 'DE-26-M-PTB-0108'");
        expect(dcoc.model?.hardwareRevisions).toEqual(['1.4']);
        expect(qs.model).toBeUndefined();
        expect(qs.manufacturer?.scope).toEqual(['MI-003']);
        expect(ddoc.legislations.map(legislation => legislation.name)).toEqual(['MID', 'EMC', 'RoHS']);
        expect(dcc.passes).toBe(true);
        expect(dcc.mainSigner?.name).toBe('Dr. Erika Mustermann');
        expect(dcc.isDueAt(T0)).toBe(false);
        expect(dcc.isDueAt('2034-10-26T00:58:00.000Z')).toBe(true);
        expect(dcc.digest).toMatch(/^[0-9a-f]{64}$/u);
        expect(dcc.signature?.signedAt).toBe(Date.parse(T0));
    });

    it('checks the declaration against the certificates it names, and each certificate covers the meter', () => {
        const dcc = calibration();

        declaration().verifyCertificate(typeExamination());
        declaration().verifyCertificate(qualitySystem());

        typeExamination().cover(dcc.item);
        qualitySystem().cover(dcc.item);

        // The meter as QA names it at runtime: its manufacturer, model and versions those of its template.
        typeExamination().cover(QIDigitalItem.ofEnergyMeter(meterOf('DE*GEF*E2*1')));

        // The DC meter of DE*GEF*E1*1, a KDM-500 of KERNBERG.
        const dcMeter = QIDigitalItem.ofEnergyMeter(meterOf('DE*GEF*E1*1'));
        expect(() => {
            typeExamination().cover(dcMeter);
        }).toThrow("The energy meter 'DE*GEF*M1*1' is no 'SM-3' of 'SAALE'!");
        expect(() => {
            qualitySystem().cover(dcMeter);
        }).toThrow("The energy meter 'DE*GEF*M1*1' is none of 'SAALE'!");
    });

    it('reads back what it writes, with its signature', () => {
        for (const document of [typeExamination(), qualitySystem(), declaration(), calibration()]) {
            const again =
                document instanceof DigitalCalibrationCertificate
                    ? DigitalCalibrationCertificate.parseText(canonicalJSON(document.toJSON()))
                    : document instanceof DigitalDeclarationOfConformity
                      ? DigitalDeclarationOfConformity.parseText(canonicalJSON(document.toJSON()))
                      : DigitalCertificateOfConformity.parseText(canonicalJSON(document.toJSON()));
            expect(canonicalJSON(again.toJSON())).toBe(canonicalJSON(document.toJSON()));
            expect(again.digest).toBe(document.digest);
        }

        expect(canonicalJSON(qualitySystem().toJSON()['manufacturer'] ?? null)).toBe(
            '{"manufacturerId":"SAALE","scope":["MI-003"],"type":"EnergyMeterManufacturer"}',
        );
        expect(qualitySystem().toJSON()['model']).toBeUndefined();
    });

    it('signs what WWCP_POI writes again of it, not the text as it is given', () => {
        // Signed as given here, the numbers without trailing zeros.
        const json = signed(calibrationJSON(), LAB_CERTIFICATES, parseDCC);
        const input = canonicalJSON(parseDCC(json).signatureInput());

        // 0.50 for 0.5, 0.080 for 0.08, "mainSigner": false, an identification with whitespace around it, a language in
        // capitals, an empty list of statements, an empty comment: the same signature input, so the same signature.
        const written = clone(json);
        const results = (written['measurementResults'] as JSONObject[])[0]?.['results'] as JSONObject[];
        const itr = defined((defined(results[1])['quantities'] as JSONObject[])[0]);
        itr['value'] = parseJSON('0.50');
        defined((defined(results[0])['quantities'] as JSONObject[])[1])['expandedUncertainty'] = parseJSON('0.080');
        defined((written['respPersons'] as JSONObject[])[1])['mainSigner'] = false;
        written['@id'] = ' DCC-2026-0815 ';
        written['measurementResults'] = [
            {
                ...defined((written['measurementResults'] as JSONObject[])[0]),
                name: { EN: 'Measurement error of the active energy' },
            },
        ];
        written['comment'] = {};

        const otherwise = parseDCC(written);

        expect(canonicalJSON(otherwise.signatureInput())).toBe(input);
        expect(input).toContain('"unit":"\\\\ampere","value":0.5}');
        expect(input).not.toContain('0.50');
        otherwise.verify(qa, T0);

        // The text as given hashes otherwise: it is not what is signed.
        const raw = createHash('sha256')
            .update(canonicalJSONBytes({ ...written, signature: without(written['signature'] as JSONObject, 'value') }))
            .digest('hex');
        expect(otherwise.digest).toBe(parseDCC(json).digest);
        expect(otherwise.digest).not.toBe(raw);

        // A revision left out is the revision 0, as it is written and signed.
        const withoutRevision = typeExaminationJSON();
        delete withoutRevision['revision'];
        expect(parseDCoC(withoutRevision).digest).toBe(parseDCoC(typeExaminationJSON()).digest);
        expect(canonicalJSON(parseDCoC(withoutRevision).signatureInput())).toContain('"revision":0');

        // A whole number written as one with zeros after its point is written as an integer.
        const quantity = QIDigitalQuantity.parse({
            value: parseJSON('63.000'),
            unit: '\\ampere',
            toleranceUpper: parseJSON('1.50'),
        });
        expect(canonicalJSON(quantity.toJSON())).toBe('{"toleranceUpper":1.5,"unit":"\\\\ampere","value":63}');
    });
});

describe('QI-Digital: refused documents', () => {
    it('refuses a document changed after it was signed, signed by a key not of its issuer, or not signed', () => {
        const changed = clone(signed(calibrationJSON(), LAB_CERTIFICATES, parseDCC));
        defined(
            (
                defined(((changed['measurementResults'] as JSONObject[])[0]?.['results'] as JSONObject[])[3])[
                    'quantities'
                ] as JSONObject[]
            )[1],
        )['value'] = parseJSON('-0.12');

        expect(() => {
            parseDCC(changed).verify(qa, T0);
        }).toThrow("The signature of the digital calibration certificate 'DCC-2026-0815' is invalid: ");

        expect(() => {
            calibration({}, PTB_CERTIFICATES).verify(qa, T0);
        }).toThrow(
            `The key '${PTB_CERTIFICATES.id}' of the digital calibration certificate 'DCC-2026-0815' is no signing key of the calibration laboratory 'EM-LAB'!`,
        );

        expect(() => {
            parseDCC(calibrationJSON()).verify(qa, T0);
        }).toThrow("The digital calibration certificate 'DCC-2026-0815' is not signed!");

        // Signed by the key of the PTB for itself: that key signs its own properties only.
        expect(() => {
            typeExamination({}, PTB_PARTY).verify(qa, T0);
        }).toThrow(
            `The signing key '${PTB_PARTY.id}' of the conformity assessment body 'PTB' may not sign 'certificates', only 'party'!`,
        );

        // A declaration is its manufacturer's.
        expect(() => {
            declaration({}, FOREIGN).verify(qa, T0);
        }).toThrow(
            `The key '${FOREIGN.id}' of the digital declaration of conformity 'DoC-SM-3-2026-01' is no signing key of the energy meter manufacturer 'SAALE'!`,
        );

        expect(() => {
            parseDCC(
                calibrationJSON({ signature: { signedAt: T0, algorithm: 'ed25519', keyId: LAB_CERTIFICATES.id, value: 'AA==' } }),
            ).verify(qa, T0);
        }).toThrow(
            "The signature of the digital calibration certificate 'DCC-2026-0815' is invalid: Unknown or noncanonical signature algorithm.",
        );

        expect(() => {
            parseDCC(
                calibrationJSON({ signature: { signedAt: T0, algorithm: 'Ed25519', keyId: LAB_CERTIFICATES.id, value: 'AA=' } }),
            ).verify(qa, T0);
        }).toThrow('is invalid: The value must contain nonempty canonical standard Base64.');
    });

    it('refuses a signature by a key not valid when it signed, or not at the time given', () => {
        const expired = network('2026-11-25T00:00:00.000Z');

        expect(() => {
            typeExamination().verify(expired);
        }).toThrow(
            `The signing key '${PTB_CERTIFICATES.id}' of the conformity assessment body 'PTB' is not valid at ${T0}, when the digital certificate of conformity 'DE-26-M-PTB-0108' was signed!`,
        );

        const later = network('2026-12-21T00:00:00.000Z');
        typeExamination().verify(later, T0);

        expect(() => {
            typeExamination().verify(later, '2026-12-22T00:00:00.000Z');
        }).toThrow(
            `The signing key '${PTB_CERTIFICATES.id}' of the conformity assessment body 'PTB' is not valid at 2026-12-22T00:00:00.000Z!`,
        );
    });

    it('refuses a certificate of conformity whose body, legislation, model or validity does not fit', () => {
        expect(() => {
            typeExamination({ notifiedBodyNumber: '0103' }).verify(qa, T0);
        }).toThrow(
            "The conformity assessment body 'PTB' is the notified body '0102', not '0103' as the digital certificate of conformity 'DE-26-M-PTB-0108' says!",
        );

        expect(() => {
            typeExamination({ legislation: { name: 'CRA' } }).verify(qa, T0);
        }).toThrow(
            "The conformity assessment body 'PTB' is not notified for the CRA, the digital certificate of conformity 'DE-26-M-PTB-0108' is issued under!",
        );

        expect(() => {
            typeExamination({ conformityAssessmentBodyId: 'NOBODY' }).verify(qa, T0);
        }).toThrow(
            "The conformity assessment body 'NOBODY' of the digital certificate of conformity 'DE-26-M-PTB-0108' is none of the roaming network 'QA'!",
        );

        expect(() => {
            typeExamination({ model: { ...MODEL, firmwareVersions: ['1.0.7', '2.0'] } }).verify(qa, T0);
        }).toThrow("The firmware version '2.0' is none of the model 'SM-3' of 'SAALE'!");

        expect(() => {
            typeExamination({ model: { ...MODEL, modelId: 'SM-4' } }).verify(qa, T0);
        }).toThrow("The energy meter model 'SM-4' is none of 'SAALE'!");

        expect(() => {
            typeExamination({ model: { ...MODEL, type: 'ChargingStationModel' } }).verify(qa, T0);
        }).toThrow("The charging station manufacturer 'SAALE' is none of the roaming network 'QA'!");

        expect(() => {
            typeExamination({ revision: 1 }).verify(qa, '2036-10-26T00:00:00.001Z');
        }).toThrow(
            "The digital certificate of conformity 'DE-26-M-PTB-0108' revision 1 is not valid at 2036-10-26T00:00:00.001Z!",
        );

        expect(() => {
            qualitySystem({
                manufacturer: { type: 'EnergyMeterManufacturer', manufacturerId: 'NOBODY', scope: ['MI-003'] },
            }).verify(qa, T0);
        }).toThrow("The energy meter manufacturer 'NOBODY' is none of the roaming network 'QA'!");

        // The certificate holder's identification compares without case.
        typeExamination({
            conformityAssessmentBodyId: 'ptb',
            model: { ...MODEL, manufacturerId: 'saale', modelId: 'sm-3' },
        }).verify(qa, T0);
    });

    it('refuses a declaration whose certificates do not fit', () => {
        const both = declaration({ model: { ...MODEL, firmwareVersions: ['1.0.7', '1.0.8'] } });

        expect(() => {
            both.verify(qa, T0);
        }).toThrow("The firmware version '1.0.8' is none of the model 'SM-3' of 'SAALE'!");

        expect(() => {
            both.verifyCertificate(typeExamination());
        }).toThrow(
            "The certificate 'DE-26-M-PTB-0108' does not cover the firmware version '1.0.8' of the digital declaration of conformity 'DoC-SM-3-2026-01'!",
        );

        expect(() => {
            declaration().verifyCertificate(typeExamination({ '@id': 'DE-26-M-PTB-0109' }));
        }).toThrow("The digital declaration of conformity 'DoC-SM-3-2026-01' names no certificate 'DE-26-M-PTB-0109'!");

        expect(() => {
            declaration().verifyCertificate(typeExamination({ module: 'F' }));
        }).toThrow("The certificate 'DE-26-M-PTB-0108' is one of the module F, not B!");

        expect(() => {
            declaration().verifyCertificate(typeExamination({ notifiedBodyNumber: '0103' }));
        }).toThrow(
            "The certificate 'DE-26-M-PTB-0108' is one of 'PTB', not of the notified body 0102 'PTB' the digital declaration of conformity 'DoC-SM-3-2026-01' names!",
        );

        expect(() => {
            declaration({ legislations: [{ name: 'EMC' }] }).verifyCertificate(typeExamination());
        }).toThrow(
            "The certificate 'DE-26-M-PTB-0108' is issued under the MID, none of the legislations of the digital declaration of conformity 'DoC-SM-3-2026-01'!",
        );

        expect(() => {
            declaration().verifyCertificate(typeExamination({ model: { ...MODEL, modelId: 'SM-4' } }));
        }).toThrow("The certificate 'DE-26-M-PTB-0108' is one of the model 'SM-4' of 'SAALE', not of 'SM-3' of 'SAALE'!");

        expect(() => {
            declaration().verifyCertificate(
                qualitySystem({
                    manufacturer: { type: 'EnergyMeterManufacturer', manufacturerId: 'KERNBERG', scope: ['MI-003'] },
                }),
            );
        }).toThrow(
            "The certificate 'DE-26-QS-PTB-0042' approves the quality system of the energy meter manufacturer 'KERNBERG', not of the energy meter manufacturer 'SAALE' of the digital declaration of conformity 'DoC-SM-3-2026-01'!",
        );

        // A quality system for products of a well-known kind takes that kind only; one of a kind not known here, any.
        expect(() => {
            declaration({
                model: { ...MODEL, type: 'ChargingStationModel', manufacturerId: 'GraphDefined', modelId: 'GD-AC44' },
            }).verifyCertificate(
                qualitySystem({
                    manufacturer: { type: 'ChargingStationManufacturer', manufacturerId: 'GraphDefined', scope: ['MI-003'] },
                }),
            );
        }).toThrow(
            "The certificate 'DE-26-QS-PTB-0042' approves a quality system for MI-003, not for the model 'GD-AC44' of the digital declaration of conformity 'DoC-SM-3-2026-01'!",
        );

        declaration({
            model: { ...MODEL, type: 'ChargingStationModel', manufacturerId: 'GraphDefined', modelId: 'GD-AC44' },
        }).verifyCertificate(
            qualitySystem({
                manufacturer: {
                    type: 'ChargingStationManufacturer',
                    manufacturerId: 'GraphDefined',
                    scope: ['charging stations'],
                },
            }),
        );

        // A name every object of JavaScript has is a category not known here as well (D113).
        for (const category of ['MI-001', 'constructor', 'toString', '__proto__', 'hasOwnProperty'])
            declaration().verifyCertificate(
                qualitySystem({
                    manufacturer: { type: 'EnergyMeterManufacturer', manufacturerId: 'SAALE', scope: [category] },
                }),
            );

        expect(() => {
            declaration({ notifiedBodies: [{ conformityAssessmentBodyId: 'BSI', notifiedBodyNumber: '0102' }] }).verify(qa, T0);
        }).toThrow(
            "The conformity assessment body 'BSI' is the notified body 'none', not '0102' as the digital declaration of conformity 'DoC-SM-3-2026-01' says!",
        );

        expect(() => {
            declaration({ notifiedBodies: [{ conformityAssessmentBodyId: 'NOBODY', notifiedBodyNumber: '0102' }] }).verify(
                qa,
                T0,
            );
        }).toThrow(
            "The notified body 'NOBODY' of the digital declaration of conformity 'DoC-SM-3-2026-01' is no conformity assessment body of the roaming network 'QA'!",
        );
    });

    it('refuses a calibration certificate of a charging station or an energy meter changed since', () => {
        expect(() => {
            calibration({ item: { ...meterItem, firmwareVersion: '1.0.8' } }).verify(qa, T0);
        }).toThrow("The energy meter 'DE*GEF*M2*1' runs the firmware version '1.0.7', not '1.0.8'!");

        expect(() => {
            calibration({ item: { ...meterItem, hardwareRevision: '1.5' } }).verify(qa, T0);
        }).toThrow("The energy meter 'DE*GEF*M2*1' is of the hardware revision '1.4', not '1.5'!");

        expect(() => {
            calibration({ item: { ...meterItem, serialNumber: 'ACM-2026-002-2' } }).verify(qa, T0);
        }).toThrow("The energy meter 'DE*GEF*M2*1' has the serial number 'ACM-2026-002-1', not 'ACM-2026-002-2'!");

        expect(() => {
            calibration({ item: { ...meterItem, modelId: 'SM-4' } }).verify(qa, T0);
        }).toThrow("The energy meter 'DE*GEF*M2*1' is one of the model 'SM-3', not of 'SM-4'!");

        expect(() => {
            calibration({ item: { type: 'EnergyMeter', id: 'meter-9' } }).verify(qa, T0);
        }).toThrow("The energy meter 'meter-9' is none of the roaming network 'QA'!");

        expect(() => {
            calibration({ calibrationLaboratoryId: 'NOBODY' }).verify(qa, T0);
        }).toThrow(
            "The calibration laboratory 'NOBODY' of the digital calibration certificate 'DCC-2026-0815' is not one of the roaming network 'QA'!",
        );

        // A charging station as it is at runtime, with what its template gives it; its identification as WWCP_POI writes it.
        const station = calibration({
            item: {
                type: 'ChargingStation',
                id: 'DEGEFS2',
                manufacturerId: 'GraphDefined',
                modelId: 'GD-AC44',
                serialNumber: 'GD-AC44-0002',
                hardwareRevision: '1.0',
                firmwareVersion: '1.8.2',
            },
        });
        station.verify(qa, T0);
        expect(station.item.id).toBe('DE*GEF*S2');
        expect(station.item.text).toBe("charging station 'DE*GEF*S2'");

        expect(() => {
            typeExamination().cover(station.item);
        }).toThrow("The charging station 'DE*GEF*S2' is no energy meter!");
        expect(() => {
            calibration({
                item: {
                    type: 'ChargingStation',
                    id: 'DE*GEF*S2',
                    manufacturerId: 'GraphDefined',
                    modelId: 'GD-AC44',
                    serialNumber: 'GD-AC44-0002',
                },
            }).verify(qa, T0);
        }).toThrow("The charging station 'DE*GEF*S2' is of the hardware revision '1.0', not ''!");

        // Its serial number is the one QA gives it, not the one the certificate names: a station replaced by another one
        // of the same identification, model and versions, or one without a serial number, is not the one calibrated
        // (csharp-review 23).
        const replaced = calibration({
            item: {
                type: 'ChargingStation',
                id: 'DE*GEF*S2',
                manufacturerId: 'GraphDefined',
                modelId: 'GD-AC44',
                serialNumber: 'GD-AC44-0003',
                hardwareRevision: '1.0',
                firmwareVersion: '1.8.2',
            },
        });
        expect(() => {
            replaced.verify(qa, T0);
        }).toThrow("The charging station 'DE*GEF*S2' has the serial number 'GD-AC44-0002', not 'GD-AC44-0003'!");
        expect(() => {
            station.verify(network(undefined, null), T0);
        }).toThrow("The charging station 'DE*GEF*S2' has the serial number '', not 'GD-AC44-0002'!");
    });

    it('takes the document URL of a certificate with a valid host and port, as Hermod reads it', () => {
        for (const [given, expected] of [
            ['https://www.ptb.example:65535/x.pdf', 'https://www.ptb.example:65535/x.pdf'],
            ['HTTP://www.ptb.example./x.pdf', 'HTTP://www.ptb.example./x.pdf'],
            ['https://[2001:db8::1]:8443/x.pdf', 'https://[2001:db8::1]:8443/x.pdf'],
            [' www.ptb.example/x y.pdf ', 'https://www.ptb.example/x y.pdf'],
        ] as const)
            expect(parseDCoC(typeExaminationJSON({ documentURL: given })).documentURL).toBe(expected);
    });

    it('refuses the document URL of a certificate whose host or port is none, or of another scheme', () => {
        for (const given of [
            'https://www.ptb.example:65536/x.pdf',
            'https://www ptb.example/x.pdf',
            'https://www..ptb.example/x.pdf',
            'https:///x.pdf',
            'wss://www.ptb.example/x.pdf',
        ])
            expect(() => parseDCoC(typeExaminationJSON({ documentURL: given }))).toThrow(`Invalid document URL '${given}'!`);
    });

    it('refuses what it cannot read, in the words of WWCP_POI', () => {
        const refused = (json: JSONObject, parse: (json: JSONValue) => unknown): string => {
            try {
                parse(json);
            } catch (e) {
                return e instanceof Error ? e.message : String(e);
            }
            throw new Error('Taken!');
        };

        expect(refused(calibrationJSON({ unsigned: 'x' }), parseDCC)).toBe(
            "Unknown property 'unsigned' of a digital calibration certificate!",
        );
        expect(refused(calibrationJSON({ '@context': DigitalCertificateOfConformity.CONTEXT }), parseDCC)).toBe(
            "The JSON-LD context of a digital calibration certificate must be 'https://open.charging.cloud/contexts/wwcp/qiDigital/digitalCalibrationCertificate/v1'!",
        );
        expect(refused(calibrationJSON({ measurementResults: [] }), parseDCC)).toBe(
            "The digital calibration certificate 'DCC-2026-0815' requires at least one measurement result!",
        );
        expect(refused(calibrationJSON({ beginPerformanceDate: '2026-10-20' }), parseDCC)).toBe(
            'The beginning of the calibration must be written as yyyy-MM-ddTHH:mm:ss.fffZ!',
        );
        expect(refused(calibrationJSON({ beginPerformanceDate: '2026-10-26T00:00:00Z' }), parseDCC)).toBe(
            'The beginning of the calibration must be written as yyyy-MM-ddTHH:mm:ss.fffZ!',
        );
        expect(refused(calibrationJSON({ countryCode: 'de' }), parseDCC)).toBe(
            "The country of the digital calibration certificate 'DCC-2026-0815' must be two capital letters, ISO 3166-1 alpha-2!",
        );
        expect(refused(calibrationJSON({ endPerformanceDate: '2026-10-25T21:57:59.999Z' }), parseDCC)).toBe(
            "The calibration of the digital calibration certificate 'DCC-2026-0815' must not end before it began!",
        );
        expect(refused(calibrationJSON({ recalibrationDue: '2026-10-25T23:58:00.000Z' }), parseDCC)).toBe(
            "The recalibration of the digital calibration certificate 'DCC-2026-0815' must be due after its calibration!",
        );
        expect(
            refused(
                calibrationJSON({
                    respPersons: [
                        { name: 'A', mainSigner: true },
                        { name: 'B', mainSigner: true },
                    ],
                }),
                parseDCC,
            ),
        ).toBe("The digital calibration certificate 'DCC-2026-0815' has at most one main signer!");
        expect(refused(calibrationJSON({ respPersons: [{ name: 'A', mainSigner: 'yes' }] }), parseDCC)).toBe(
            'Invalid responsible person \'{"name":"A","mainSigner":"yes"}\': Whether a person is the main signer must be true or false!',
        );
        expect(refused(calibrationJSON({ performanceLocation: 'laboratory' }), parseDCC)).toBe(
            "Invalid performance location 'laboratory'!",
        );
        expect(refused(calibrationJSON({ '@id': ' ' }), parseDCC)).toBe(
            "Invalid digital calibration certificate identification ' '!",
        );
        expect(refused(calibrationJSON({ item: undefined as unknown as JSONValue }), parseDCC)).toContain('requires its item');
        expect(refused(calibrationJSON({ signature: 'x' }), parseDCC)).toBe('The signature must be a JSON object!');
        expect(refused(calibrationJSON({ signature: { signedAt: T0, algorithm: 'Ed25519', keyId: 'k' } }), parseDCC)).toBe(
            'Invalid signature: A signature requires a signing timestamp, an algorithm, a key identification and a value!',
        );
        expect(refused(calibrationJSON({ item: { ...meterItem, firmwareVersion: ' 1.0.7' } }), parseDCC)).toBe(
            "Invalid item: Invalid firmware version ' 1.0.7'!",
        );
        expect(refused(calibrationJSON({ item: { type: 'EnergyMeter', id: 'M', modelId: 'SM-3' } }), parseDCC)).toBe(
            "Invalid item: The energy meter 'M' names its model with its manufacturer!",
        );
        expect(refused(calibrationJSON({ item: { type: 'ChargingStation', id: 'S1' } }), parseDCC)).toBe(
            "Invalid item: Invalid charging station identification 'S1'!",
        );

        // Numbers are numbers, texts of languages are texts in languages.
        const quantity = (more: JSONObject): string =>
            refused({ value: 1, unit: '\\percent', ...more }, json => QIDigitalQuantity.parse(json as JSONObject));
        expect(quantity({ value: '0.5' })).toBe('The value of a quantity must be a number!');
        expect(quantity({ coverageFactor: 2 })).toBe('A coverage factor or probability is one of an expanded uncertainty!');
        expect(quantity({ expandedUncertainty: parseJSON('0.1'), coverageProbability: parseJSON('1.5') })).toBe(
            'The coverage probability of a quantity must be greater than 0 and at most 1!',
        );
        expect(quantity({ expandedUncertainty: parseJSON('-0.1') })).toBe(
            'The expanded uncertainty of a quantity must not be negative!',
        );
        expect(quantity({ toleranceLower: 1, toleranceUpper: 0 })).toBe(
            'The lower tolerance limit of a quantity must not exceed its upper one!',
        );
        expect(quantity({ refType: 'basic value' })).toBe('The refType of a quantity must not be empty nor contain whitespace!');
        expect(quantity({ unit: ' \\percent' })).toBe(
            'The unit of a quantity must neither be empty nor begin or end with whitespace!',
        );
        expect(quantity({ conformity: 'pass' })).toBe("Invalid conformity 'pass'!");
        expect(quantity({ name: { en: 'Error', xx: 'Fehler' } })).toBe(
            "JSON property 'name' (name of a quantity) could not be parsed: 'xx' is no language!",
        );
        expect(quantity({ name: { en: 5 } })).toBe(
            "JSON property 'name' (name of a quantity) could not be parsed: the text in 'en' must be a text!",
        );
        expect(quantity({ name: { en: 'Error', EN: 'Error' } })).toBe(
            "JSON property 'name' (name of a quantity) could not be parsed: the language 'en' is given twice!",
        );
        expect(quantity({ name: 'Error' })).toBe("JSON property 'name' is not an object!");

        // A whole number beyond Int64, however it is written, is refused with its plain digits, as
        // A_whole_number_beyond_Int64_is_refused_in_words of WWCP_POI 07549ac has it.
        const coverage = (written: string): string | undefined => {
            try {
                QIDigitalQuantity.parse(
                    parseJSON(
                        `{"refType": "basic_measurementError", "value": 0.42, "unit": "percent", "expandedUncertainty": 0.08, "coverageFactor": ${written}, "coverageProbability": 0.95}`,
                    ) as JSONObject,
                );
                return undefined;
            } catch (e) {
                return e instanceof Error ? e.message : String(e);
            }
        };
        const beyond = (digits: string): string =>
            `The coverage factor ${digits} is beyond the whole numbers WWCP_POI holds (Int64)!`;
        expect(coverage('9223372036854775808')).toBe(beyond('9223372036854775808'));
        expect(coverage('-9223372036854775809')).toBe(beyond('-9223372036854775809'));
        expect(coverage('123456789012345678901234567890')).toBe(beyond('123456789012345678901234567890'));
        expect(coverage('9223372036854775808.0')).toBe(beyond('9223372036854775808'));
        expect(coverage('9.223372036854775808E18')).toBe(beyond('9223372036854775808'));
        expect(coverage('9223372036854775807')).toBeUndefined();
        expect(coverage('1.5E3')).toBeUndefined();
        expect(
            refused(
                calibrationJSON({
                    measurementResults: [{ name: { en: 'M' }, results: [{ name: { en: 'R' }, quantities: [{ value: 1 }] }] }],
                }),
                parseDCC,
            ),
        ).toBe(
            'Invalid measurement result \'{"name":{"en":"M"},"results":[{"name":{"en":"R"},"quantities":[{"value":1}]}]}\': Invalid result \'{"name":{"en":"R"},"quantities":[{"value":1}]}\': Invalid quantity \'{"value":1}\': A quantity requires a value and a unit!',
        );

        // The holder of a certificate as its module asks for.
        const noManufacturer = qualitySystemJSON();
        delete noManufacturer['manufacturer'];
        expect(refused(qualitySystemJSON({ model: MODEL }), parseDCoC)).toBe(
            "The digital certificate of conformity 'DE-26-QS-PTB-0042' of the module D approves the quality system of a manufacturer and names it, not a model!",
        );
        expect(refused(noManufacturer, parseDCoC)).toBe(
            "The digital certificate of conformity 'DE-26-QS-PTB-0042' of the module D requires the manufacturer whose quality system it approves!",
        );
        expect(
            refused(
                typeExaminationJSON({
                    manufacturer: { type: 'EnergyMeterManufacturer', manufacturerId: 'SAALE', scope: ['MI-003'] },
                }),
                parseDCoC,
            ),
        ).toBe(
            "The digital certificate of conformity 'DE-26-M-PTB-0108' of the module B is for a model and names it, not a manufacturer!",
        );
        expect(refused(typeExaminationJSON({ notifiedBodyNumber: '102' }), parseDCoC)).toBe(
            "The number of the notified body of the digital certificate of conformity 'DE-26-M-PTB-0108' must be four digits!",
        );
        expect(refused(typeExaminationJSON({ validUntil: '2026-10-26T00:00:00.000Z' }), parseDCoC)).toBe(
            "The digital certificate of conformity 'DE-26-M-PTB-0108' must be valid until after it is valid from!",
        );
        expect(refused(typeExaminationJSON({ revision: parseJSON('1.0') }), parseDCoC)).toBe(
            'The revision of a digital certificate of conformity must be an integer from 0!',
        );
        expect(refused(typeExaminationJSON({ conditions: [{}] }), parseDCoC)).toBe(
            "A condition of the digital certificate of conformity 'DE-26-M-PTB-0108' must not be empty!",
        );
        expect(
            refused(
                typeExaminationJSON({ standards: [{ reference: 'EN 50470-3:2022' }, { reference: 'EN 50470-3:2022' }] }),
                parseDCoC,
            ),
        ).toBe('A standard of a certificate of conformity must not be given twice!');
        expect(refused(typeExaminationJSON({ documentURL: 'ftp://www.ptb.example/x.pdf' }), parseDCoC)).toBe(
            "Invalid document URL 'ftp://www.ptb.example/x.pdf'!",
        );
        expect(refused(typeExaminationJSON({ model: { ...MODEL, firmwareVersions: [] } }), parseDCoC)).toBe(
            "Invalid model: A document of conformity of the energy meter model 'SM-3' names at least one firmware version of it!",
        );
        expect(refused(typeExaminationJSON({ model: { ...MODEL, hardwareRevisions: ['1.4', '1.4'] } }), parseDCoC)).toBe(
            "Invalid model: A hardware revision of the energy meter model 'SM-3' must not be given twice!",
        );
        expect(refused(typeExaminationJSON({ model: { ...MODEL, firmwareVersions: [' 1.0.7'] } }), parseDCoC)).toBe(
            "Invalid model: Invalid firmware version ' 1.0.7'!",
        );
        expect(refused(typeExaminationJSON({ model: { ...MODEL, type: 'Meter' } }), parseDCoC)).toBe(
            "Invalid model: The type of a model must be 'ChargingStationModel' or 'EnergyMeterModel'!",
        );
        expect(
            refused(
                qualitySystemJSON({
                    manufacturer: {
                        type: 'EnergyMeterManufacturer',
                        manufacturerId: 'SAALE',
                        scope: ['MI-003'],
                        modelId: 'SM-3',
                    },
                }),
                parseDCoC,
            ),
        ).toBe("Invalid manufacturer: Unknown property 'modelId' of a manufacturer!");
        expect(
            refused(
                qualitySystemJSON({ manufacturer: { type: 'EnergyMeterManufacturer', manufacturerId: 'SAALE', scope: [] } }),
                parseDCoC,
            ),
        ).toBe(
            "Invalid manufacturer: A certificate of the quality system of the energy meter manufacturer 'SAALE' names at least one category of its scope!",
        );
        expect(
            refused(
                qualitySystemJSON({
                    manufacturer: { type: 'EnergyMeterManufacturer', manufacturerId: 'SAALE', scope: ['MI-003', 'MI-003'] },
                }),
                parseDCoC,
            ),
        ).toBe("Invalid manufacturer: A category of the scope of the energy meter manufacturer 'SAALE' must not be given twice!");

        expect(refused(declarationJSON({ legislations: [] }), parseDDoC)).toBe(
            "The digital declaration of conformity 'DoC-SM-3-2026-01' names at least one Union harmonisation legislation!",
        );
        expect(refused(declarationJSON({ legislations: [MID, MID] }), parseDDoC)).toBe(
            'A legislation of a declaration of conformity must not be given twice!',
        );
        expect(refused(declarationJSON({ placeOfIssue: ' ' }), parseDDoC)).toBe(
            "The digital declaration of conformity 'DoC-SM-3-2026-01' requires its place of issue!",
        );
        expect(
            refused(
                declarationJSON({ notifiedBodies: [{ conformityAssessmentBodyId: 'PTB', notifiedBodyNumber: '102' }] }),
                parseDDoC,
            ),
        ).toBe(
            'Invalid notified body \'{"conformityAssessmentBodyId":"PTB","notifiedBodyNumber":"102"}\': The number of a notified body must be four digits!',
        );
        expect(refused(declarationJSON({ signatory: { name: 'Jane Doe ' } }), parseDDoC)).toBe(
            'Invalid signatory: The name of a person must neither be empty nor begin or end with whitespace!',
        );
    });
});

describe('QI-Digital: the parts', () => {
    it('tells modules, coverage and tolerance as WWCP_POI does', () => {
        expect(['D', 'D1', 'E', 'E1', 'H', 'H1'].every(module => approvesQualitySystem(module as never))).toBe(true);
        expect(['B', 'F', 'F1', 'G'].some(module => approvesQualitySystem(module as never))).toBe(false);

        const model = QIDigitalModel.parse(MODEL);
        expect(model.covers('1.4', '1.0.7')).toBe(true);
        expect(model.covers('1.4', '1.0.8')).toBe(false);

        const manufacturer = QIDigitalManufacturer.parse({
            type: 'EnergyMeterManufacturer',
            manufacturerId: 'SAALE',
            scope: ['MI-003'],
        });
        expect(manufacturer.inScope('EnergyMeter')).toBe(true);
        expect(manufacturer.inScope('ChargingStation')).toBe(false);
        expect(manufacturer.makes(model)).toBe(true);

        const within = QIDigitalQuantity.parse({
            value: parseJSON('-0.21'),
            unit: '\\percent',
            expandedUncertainty: parseJSON('0.08'),
            toleranceLower: parseJSON('-1.0'),
            toleranceUpper: parseJSON('1.0'),
        });
        expect(within.isWithinTolerance).toBe(true);
        expect(
            QIDigitalQuantity.parse({
                value: parseJSON('0.95'),
                unit: '\\percent',
                expandedUncertainty: parseJSON('0.08'),
                toleranceUpper: 1,
            }).isWithinTolerance,
        ).toBe(false);
        expect(QIDigitalQuantity.parse({ value: 1, unit: '\\percent' }).isWithinTolerance).toBeUndefined();

        expect(
            calibration({
                measurementResults: [{ name: { en: 'M' }, results: [loadPoint('Imax', '63', '-0.95', '1.0', 'Fail')] }],
            }).passes,
        ).toBe(false);
    });
});

describe('QI-Digital: bundle verification, station proofs and POIClient.qiDigital (14.10)', () => {
    const published = RoamingNetwork.parse(readJSON('published/QA.json'));
    const docs = (): JSONObject[] => [
        readJSON('published/PTB-DE-26-M-PTB-0108.json') as JSONObject,
        readJSON('published/PTB-DE-26-QS-PTB-0042.json') as JSONObject,
        readJSON('published/SAALE-DoC-SM-3-2026-01.json') as JSONObject,
        readJSON('published/EM-LAB-DCC-2026-0815.json') as JSONObject,
    ];

    const partial = (entities: readonly JSONObject[], kind: TreeNodeKind, indices: readonly number[]): JSONObject => {
        const hashes = entities.map(entity => leafHash('sha256', canonicalJSONBytes(skeleton(entity, kind, 'sha256'))));
        return {
            '@size': entities.length,
            '@leaves': [...indices]
                .sort((a, b) => a - b)
                .map(index => ({
                    '@index': index,
                    '@auditPath': auditPath('sha256', hashes, index).map(bytes => Buffer.from(bytes).toString('hex')),
                    '@entity': skeleton(defined(entities[index]), kind, 'sha256'),
                })),
        };
    };

    const makeS2StationProof = (
        includeBodyIds: readonly string[],
        includeLaboratoryIds: readonly string[] = [],
    ): { anchor: TrustAnchor; proof: JSONObject } => {
        const netJSON = clone(readJSON('published/QA.json') as JSONObject);
        delete netJSON['eTags'];

        const alphaId = SAALE_MODELS;
        const betaId = FOREIGN;
        const alphaSign = PTB_PARTY;
        const betaSign = LAB_CERTIFICATES;
        const idKeys = [
            { '@id': alphaId.id, key: alphaId.cose, holder: 'Alpha' },
            { '@id': betaId.id, key: betaId.cose, holder: 'Beta' },
        ].sort(byId);

        const stmtFields: JSONObject = {
            roamingNetworkId: 'QA',
            roamingNetworkOperatorId: 'OCC',
            identityKeys: idKeys,
            minConsensus: 2,
            signedAt: '2026-10-20T00:00:00.000Z',
            validUntil: '2027-01-20T00:00:00.000Z',
        };
        const signObj = (signer: Key, ctx: string, fields: JSONObject): JSONObject => ({
            algorithm: 'Ed25519',
            keyId: signer.id,
            value: signedBy(
                signer.seed,
                canonicalJSONBytes({ '@context': ctx, algorithm: 'Ed25519', keyId: signer.id, ...fields }),
            ),
        });
        const keyStatement: JSONObject = {
            ...stmtFields,
            signatures: [alphaId, betaId].map(s =>
                signObj(s, 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/keyStatement/v3', stmtFields),
            ),
        };
        const certOf = (sk: Key, ik: Key, holder: string): JSONObject => {
            const fields: JSONObject = {
                roamingNetworkOperatorId: 'OCC',
                signedAt: '2026-10-20T00:00:00.000Z',
                signingKey: { '@id': sk.id, key: sk.cose, notAfter: '2027-10-20T00:00:00.000Z', holder, usages: ['party'] },
            };
            return {
                ...fields,
                ...signObj(ik, 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/signingKeyCertificate/v2', fields),
            };
        };

        netJSON['operator'] = {
            '@id': 'OCC',
            name: { en: 'Open Charging Cloud' },
            minConsensus: 2,
            keyStatement,
            signingKeyCertificates: [certOf(alphaSign, alphaId, 'Alpha'), certOf(betaSign, betaId, 'Beta')].sort((a, b) =>
                asText((a['signingKey'] as JSONObject)['@id']) < asText((b['signingKey'] as JSONObject)['@id']) ? -1 : 1,
            ),
            identityKeys: idKeys,
            created: '2026-10-01T00:00:00.000Z',
            lastChange: '2026-10-20T00:00:00.000Z',
        };

        const net = RoamingNetwork.parse(netJSON);
        const eff = net.effectiveContent;
        const rootSkel = skeleton(eff, 'roamingNetwork', 'sha256');
        const operators = eff['chargingStationOperators'] as JSONObject[];
        const op0 = defined(operators[0]);
        const pools = op0['chargingPools'] as JSONObject[];
        const p2Index = pools.findIndex(p => (p['chargingStations'] as JSONObject[]).some(s => s['@id'] === 'DE*GEF*S2'));
        const p2 = defined(pools[p2Index]);
        const stations = p2['chargingStations'] as JSONObject[];
        const s2Index = stations.findIndex(s => s['@id'] === 'DE*GEF*S2');
        const s2 = defined(stations[s2Index]);

        const poolSkel = skeleton(p2, 'chargingPool', 'sha256');
        poolSkel['chargingStations'] = {
            '@size': stations.length,
            '@leaves': [
                {
                    '@index': s2Index,
                    '@auditPath': auditPath(
                        'sha256',
                        stations.map(st => leafHash('sha256', canonicalJSONBytes(skeleton(st, 'chargingStation', 'sha256')))),
                        s2Index,
                    ).map(b => Buffer.from(b).toString('hex')),
                    '@entity': s2,
                },
            ],
        };

        const tariffs = op0['chargingTariffs'] as JSONObject[];
        const tAcIndex = tariffs.findIndex(t => t['@id'] === 'DE*GEF*T_AC');
        const opSkel = skeleton(op0, 'chargingStationOperator', 'sha256');
        opSkel['chargingPools'] = {
            '@size': pools.length,
            '@leaves': [
                {
                    '@index': p2Index,
                    '@auditPath': auditPath(
                        'sha256',
                        pools.map(pl => leafHash('sha256', canonicalJSONBytes(skeleton(pl, 'chargingPool', 'sha256')))),
                        p2Index,
                    ).map(b => Buffer.from(b).toString('hex')),
                    '@entity': poolSkel,
                },
            ],
        };
        opSkel['chargingTariffs'] = partial(tariffs, 'leaf', [tAcIndex]);

        rootSkel['chargingStationOperators'] = {
            '@size': operators.length,
            '@leaves': [
                {
                    '@index': 0,
                    '@auditPath': auditPath(
                        'sha256',
                        operators.map(o =>
                            leafHash('sha256', canonicalJSONBytes(skeleton(o, 'chargingStationOperator', 'sha256'))),
                        ),
                        0,
                    ).map(b => Buffer.from(b).toString('hex')),
                    '@entity': opSkel,
                },
            ],
        };

        const csMakers = eff['chargingStationManufacturers'] as JSONObject[];
        const gdIndex = csMakers.findIndex(m => m['@id'] === 'GraphDefined');
        const gd = defined(csMakers[gdIndex]);
        const gdModels = gd['chargingStationModels'] as JSONObject[];
        const ac44Index = gdModels.findIndex(m => m['@id'] === 'GD-AC44');
        const gdSkel = skeleton(gd, 'chargingStationManufacturer', 'sha256');
        gdSkel['chargingStationModels'] = partial(gdModels, 'leaf', [ac44Index]);
        rootSkel['chargingStationManufacturers'] = {
            '@size': csMakers.length,
            '@leaves': [
                {
                    '@index': gdIndex,
                    '@auditPath': auditPath(
                        'sha256',
                        csMakers.map(m =>
                            leafHash('sha256', canonicalJSONBytes(skeleton(m, 'chargingStationManufacturer', 'sha256'))),
                        ),
                        gdIndex,
                    ).map(b => Buffer.from(b).toString('hex')),
                    '@entity': gdSkel,
                },
            ],
        };

        const emMakers = eff['energyMeterManufacturers'] as JSONObject[];
        const saaleIndex = emMakers.findIndex(m => m['@id'] === 'SAALE');
        const saale = defined(emMakers[saaleIndex]);
        const emModels = saale['energyMeterModels'] as JSONObject[];
        const sm3Index = emModels.findIndex(m => m['@id'] === 'SM-3');
        const saaleSkel = skeleton(saale, 'energyMeterManufacturer', 'sha256');
        saaleSkel['energyMeterModels'] = partial(emModels, 'leaf', [sm3Index]);
        rootSkel['energyMeterManufacturers'] = {
            '@size': emMakers.length,
            '@leaves': [
                {
                    '@index': saaleIndex,
                    '@auditPath': auditPath(
                        'sha256',
                        emMakers.map(m =>
                            leafHash('sha256', canonicalJSONBytes(skeleton(m, 'energyMeterManufacturer', 'sha256'))),
                        ),
                        saaleIndex,
                    ).map(b => Buffer.from(b).toString('hex')),
                    '@entity': saaleSkel,
                },
            ],
        };

        const bodies = eff['conformityAssessmentBodies'] as JSONObject[];
        const bodyIndices = includeBodyIds.map(id => bodies.findIndex(b => b['@id'] === id)).filter(i => i >= 0);
        if (bodyIndices.length > 0)
            rootSkel['conformityAssessmentBodies'] = partial(bodies, 'conformityAssessmentBody', bodyIndices);

        const laboratories = eff['calibrationLaboratories'] as JSONObject[];
        const laboratoryIndices = includeLaboratoryIds
            .map(id => laboratories.findIndex(l => l['@id'] === id))
            .filter(i => i >= 0);
        if (laboratoryIndices.length > 0) rootSkel['calibrationLaboratories'] = partial(laboratories, 'leaf', laboratoryIndices);

        const eTag = net.effectiveTreeETag('sha256');
        const commitId = createHash('sha256').update('s2-proof-commit').digest('hex');
        const attestOf = (sk: Key): JSONObject => {
            const fields: JSONObject = {
                roamingNetworkId: 'QA',
                commitId,
                revision: 12,
                eTag: etagToJSON(eTag),
                role: 'roamingNetworkOperator',
                signedAt: '2026-12-20T20:03:45.000Z',
                validUntil: '2026-12-20T20:18:45.000Z',
            };
            return {
                ...fields,
                ...signObj(sk, 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/attestation/v1', fields),
            };
        };

        const anchor = TrustAnchor.fromJSON({
            '@id': 'QA',
            '@context': 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/trustAnchor/v2',
            urls: ['https://hub.example/poi/RNs/QA'],
            keys: idKeys.map(k => asText(k['@id'])),
            minConsensus: 2,
        });

        return {
            anchor,
            proof: {
                '@context': PROOF_CONTEXT,
                hashAlgorithm: 'sha256',
                commitId,
                revision: 12,
                roamingNetwork: rootSkel,
                attestations: [attestOf(alphaSign), attestOf(betaSign)],
            },
        };
    };

    it('replays a QI report against a pinned anchor and the original station proof', () => {
        const { anchor, proof } = makeS2StationProof(['PTB'], ['EM-LAB']);
        const bytes = new TextEncoder().encode(anchor.toQRCode());
        const plan = {
            profile: 'qi-bundle',
            evaluatedAt: Date.parse(AT),
            authoritySha256: createHash('sha256').update(bytes).digest('hex'),
            target: { evseId: 'DE*GEF*E2*1' },
            policy: {},
        } as const;
        const inputs = [
            { role: 'trust-anchor', bytes },
            { role: 'station-proof', bytes: canonicalJSONBytes(proof) },
            ...docs().map(doc => ({ role: 'document' as const, bytes: canonicalJSONBytes(doc) })),
        ] as const;
        const report = createVerificationReport(plan, inputs, { evidence: 'full' });
        expect(report.decision).toMatchObject({ result: 'valid', finding: { complianceLevel: 'full-metrological-chain' } });
        expect(replayVerificationReport(report, plan).decision).toEqual(report.decision);
        expect(() => replayVerificationReport(report, { ...plan, authoritySha256: '0'.repeat(64) })).toThrow('not reproduced');
    });

    it('applies each issuer revocation at signing and at evaluation across all four document types', () => {
        const documents = docs();
        const at = Date.parse(AT);
        for (const raw of documents) {
            const signature = defined(parseQIDigitalDocument(raw).document.signature);
            const run = (invalidFrom: number): Checked<VerifiedQIDigitalBundle> =>
                check(() =>
                    verifyQIDigitalBundle({
                        network: published,
                        at,
                        documents,
                        policy: { revocations: [{ keyId: signature.keyId, invalidFrom }] },
                    }),
                );
            expect(run(Math.max(at, signature.signedAt) + 1).ok).toBe(true);
            for (const time of [signature.signedAt, at])
                expect(run(time)).toMatchObject({ ok: false, reasonCode: 'KEY_REVOKED' });
        }
    });

    it('rejects malformed calibration policies and non-finite times instead of weakening bundle checks', () => {
        const base = { network: published, at: AT, documents: docs() };
        for (const field of [
            'requirePassingCalibration',
            'requireNotDueForRecalibration',
            'requireAccreditedCalibration',
            'requireCompleteDeclarationCertificates',
            'requireTypeExamination',
            'requireCalibrationCertificate',
            'requireQualitySystemApproval',
            'requireDeclarationOfConformity',
        ])
            expect(check(() => verifyQIDigitalBundle({ ...base, policy: { [field]: 'false' } }))).toMatchObject({
                reasonCode: 'INVALID_POLICY',
            });
        for (const invalidFrom of [NaN, Infinity]) {
            expect(
                check(() => verifyQIDigitalBundle({ ...base, policy: { revocations: [{ keyId: 'issuer', invalidFrom }] } })),
            ).toMatchObject({ reasonCode: 'INVALID_POLICY' });
            expect(check(() => verifyQIDigitalBundle({ ...base, at: invalidFrom }))).toMatchObject({
                reasonCode: 'INVALID_TIME',
            });
        }
    });

    it.each([0, 1, 2, 3])('rejects duplicate document %i and retains the preceding checks', index => {
        const documents = docs();
        const trace = new VerificationTrace();
        const result = check(() =>
            verifyQIDigitalBundle(
                {
                    network: published,
                    at: AT,
                    documents: [...documents, defined(documents[index])],
                },
                trace,
            ),
        );
        expect(result).toMatchObject({ ok: false, reasonCode: 'QI_DOCUMENT_INVALID' });
        if (!result.ok) expect(result.error).toContain('Duplicate');
        expect(trace.steps[0]?.children?.filter(step => step.id === 'qi.document')).toHaveLength(4);
    });

    it.each([0, 2, 3])('applies local issuer revocation at the evaluation boundary to document %i', index => {
        const documents = docs();
        const keyId = defined(parseQIDigitalDocument(defined(documents[index])).document.signature).keyId;
        const run = (invalidFrom: number): Checked<VerifiedQIDigitalBundle> =>
            check(() =>
                verifyQIDigitalBundle({
                    network: published,
                    at: AT,
                    documents,
                    policy: { revocations: [{ keyId, invalidFrom }] },
                }),
            );
        expect(run(Date.parse(AT) + 1).ok).toBe(true);
        expect(run(Date.parse(AT))).toMatchObject({ ok: false, reasonCode: 'KEY_REVOKED' });
    });

    it.each([
        ['requireTypeExamination', 3],
        ['requireQualitySystemApproval', 0],
        ['requireDeclarationOfConformity', 0],
        ['requireCalibrationCertificate', 0],
    ] as const)('enforces %s even for a valid partial bundle', (requirement, index) => {
        const base = { network: published, documents: [defined(docs()[index])], at: AT };
        expect(verifyQIDigitalBundle(base).complianceLevel).toBe(index === 3 ? 'calibrated' : 'partial');
        expect(check(() => verifyQIDigitalBundle({ ...base, policy: { [requirement]: true } }))).toMatchObject({
            ok: false,
            reasonCode: 'QI_DOCUMENT_MISSING',
        });
    });

    it('requires referenced certificates by default and honours explicit partial review', () => {
        const base = { network: published, documents: [defined(docs()[2])], at: AT };
        expect(check(() => verifyQIDigitalBundle(base))).toMatchObject({ ok: false, reasonCode: 'QI_DOCUMENT_MISSING' });
        const policy = { requireCompleteDeclarationCertificates: false };
        expect(verifyQIDigitalBundle({ ...base, policy }).complianceLevel).toBe('partial');
    });

    it.each([
        { evseId: 'DE*GEF*E9999' },
        { evseId: 'DE*GEF*E2*1', chargingStationOperatorId: 'DE*BAD' },
        { evseId: 'DE*GEF*E2*1', chargingStationId: 'DE*GEF*S1' },
        { evseId: 'DE*GEF*E2*1', meterId: 'DE*GEF*M1*1' },
        { evseId: ' ', meterSource: 'evse-meter' },
        { chargingStationId: 'invalid' },
        { chargingStationId: 'DE*GEF*S9999' },
        { chargingStationId: 'DE*GEF*S2', meterSource: 'charging-station', meterId: 'DE*GEF*M2*1' },
        { chargingStationId: 'DE*GEF*S2', meterSource: 'station-meter', meterId: 'DE*GEF*M9999' },
        { meterId: 'DE*GEF*M2*1' },
    ] as const)('refuses inconsistent equipment selection %o', selector => {
        expect(check(() => verifyQIDigitalBundle({ network: published, at: AT, documents: docs(), ...selector }))).toMatchObject({
            ok: false,
            reasonCode: 'QI_TARGET_MISMATCH',
        });
    });

    it('selects an EVSE as its type reads it, with or without stars', () => {
        const { anchor, proof } = makeS2StationProof(['PTB'], ['EM-LAB']);
        const station = verifyChargingStation(anchor, proof, { at: AT });

        for (const selector of [
            { evseId: 'DE*GEF*E2*1' },
            { evseId: 'DEGEF*E2*1' },
            { evseId: 'DEGEFE21' },
            { evseId: 'de*gef*E2*1' },
            { evseId: ' DE*GEF*E2*1\t' },
            { evseId: 'DE*GEF*E2*1', chargingStationOperatorId: 'DE*GEF' },
            { evseId: 'DE*GEF*E2*1', chargingStationOperatorId: 'DEGEF' },
            { evseId: 'DE*GEF*E2*1', chargingStationOperatorId: ' de*gef ' },
            { evseId: 'DEGEFE21', chargingStationId: 'DEGEFS2' },
        ] as const) {
            const ofNetwork = verifyQIDigitalBundle({ network: published, at: AT, documents: docs(), ...selector });
            expect(ofNetwork.targetItem?.id, JSON.stringify(selector)).toBe('DE*GEF*M2*1');
            expect(ofNetwork.complianceLevel).toBe('full-metrological-chain');

            const ofStation = verifyQIDigitalBundle({ station, documents: docs(), ...selector });
            expect(ofStation.targetItem?.id, JSON.stringify(selector)).toBe('DE*GEF*M2*1');
        }
    });

    it('refuses a selection that is none, or of another operator', () => {
        for (const [selector, error] of [
            // The E of an EVSE and the S of a charging station are upper case.
            [{ evseId: 'de*gef*e2*1' }, "Invalid EVSE identification 'de*gef*e2*1'!"],
            [{ evseId: ' E2*1' }, "Invalid EVSE identification ' E2*1'!"],
            [{ evseId: 'XX*GEF*E2*1' }, "Invalid EVSE identification 'XX*GEF*E2*1'!"],
            [{ chargingStationId: ' de*gef*s2' }, "Invalid charging station identification ' de*gef*s2'!"],
            [{ chargingStationId: 'XX*GEF*S2' }, "Invalid charging station identification 'XX*GEF*S2'!"],
            [
                { evseId: 'DE*GEF*E2*1', chargingStationOperatorId: 'DE*XXX' },
                "The EVSE 'DE*GEF*E2*1' is unknown in the roaming network 'QA'!",
            ],
            [
                { chargingStationId: 'DE*GEF*S2', chargingStationOperatorId: 'DE*XXX' },
                "The charging station 'DE*GEF*S2' is unknown in the roaming network 'QA'!",
            ],
            // An operator that is none is refused before anything is looked for, also where nothing else selects a target (D118).
            [
                { evseId: 'DE*GEF*E2*1', chargingStationOperatorId: 'GEF' },
                "Invalid charging station operator identification 'GEF'!",
            ],
            [
                { chargingStationId: 'DE*GEF*S2', chargingStationOperatorId: 'GEF' },
                "Invalid charging station operator identification 'GEF'!",
            ],
            [{ chargingStationOperatorId: ' GEF' }, "Invalid charging station operator identification ' GEF'!"],
            [{ chargingStationOperatorId: 'XX*GEF' }, "Invalid charging station operator identification 'XX*GEF'!"],
        ] as const)
            expect(
                check(() => verifyQIDigitalBundle({ network: published, at: AT, documents: docs(), ...selector })),
            ).toMatchObject({ ok: false, reasonCode: 'QI_TARGET_MISMATCH', error });
    });

    it('selects a charging station of its operator, in a network and in a verified station', () => {
        const documents = [defined(docs()[0])];
        const select = { chargingStationId: 'DEGEFS2', meterSource: 'station-meter' } as const;
        const noMeters = "The charging station 'DE*GEF*S2' has no station-level energy meters!";
        const { anchor, proof } = makeS2StationProof(['PTB']);
        const station = verifyChargingStation(anchor, proof, { at: AT });

        // The charging station is found, and has no meters of its own.
        for (const chargingStationOperatorId of ['DE*GEF', 'DEGEF', 'de*gef']) {
            expect(() =>
                verifyQIDigitalBundle({ network: published, at: AT, documents, ...select, chargingStationOperatorId }),
            ).toThrow(noMeters);
            expect(() => verifyQIDigitalBundle({ station, documents, ...select, chargingStationOperatorId })).toThrow(noMeters);
        }

        expect(check(() => verifyQIDigitalBundle({ station, documents, evseId: 'de*gef*e2*1' }))).toMatchObject({
            ok: false,
            reasonCode: 'QI_TARGET_MISMATCH',
            error: "Invalid EVSE identification 'de*gef*e2*1'!",
        });
        expect(() => verifyQIDigitalBundle({ station, documents, evseId: 'DEGEFE99' })).toThrow(
            "The EVSE 'DEGEFE99' is unknown at the charging station 'DE*GEF*S2'!",
        );
    });

    it('extracts body IDs, parses polymorphically, and verifies full bundles against QA and station proofs', async () => {
        const allDocs = docs();
        expect(qiDigitalBodyIds(allDocs)).toEqual(['PTB']);
        expect(qiDigitalLaboratoryIds(allDocs)).toEqual(['EM-LAB']);
        expect(qiDigitalLaboratoryIds(allDocs, [readText('published/EM-LAB-DCC-2026-0815.xml'), '<no XML'])).toEqual(['EM-LAB']);
        expect(allDocs.map(d => parseQIDigitalDocument(d).kind)).toEqual([
            'certificateOfConformity',
            'certificateOfConformity',
            'declarationOfConformity',
            'calibrationCertificate',
        ]);

        const netBundle = verifyQIDigitalBundle({
            network: published,
            documents: allDocs,
            at: AT,
            evseId: 'DE*GEF*E2*1',
            policy: {
                requireTypeExamination: true,
                requireQualitySystemApproval: true,
                requireDeclarationOfConformity: true,
                requireCalibrationCertificate: true,
            },
        });
        expect(netBundle.trustSource).toBe('roaming-network');
        expect(netBundle.complianceLevel).toBe('full-metrological-chain');
        expect(netBundle.targetItem?.id).toBe('DE*GEF*M2*1');
        expect(netBundle.documents).toHaveLength(4);

        const withoutBodies = makeS2StationProof([]);
        expect(() =>
            verifyQIDigitalBundle({
                trust: withoutBodies.anchor,
                stationProof: withoutBodies.proof,
                documents: allDocs,
                at: AT,
                evseId: 'DE*GEF*E2*1',
            }),
        ).toThrow("The conformity assessment body 'PTB'");

        // The calibration laboratory of the calibration certificate is none of the bodies: it is asked for on its own.
        const withoutLaboratories = makeS2StationProof(['PTB']);
        expect(() =>
            verifyQIDigitalBundle({
                trust: withoutLaboratories.anchor,
                stationProof: withoutLaboratories.proof,
                documents: allDocs,
                at: AT,
                evseId: 'DE*GEF*E2*1',
            }),
        ).toThrow(
            "The calibration laboratory 'EM-LAB' of the digital calibration certificate 'DCC-2026-0815' is not one of the roaming network 'QA'!",
        );

        const withBodies = makeS2StationProof(['PTB'], ['EM-LAB']);
        const trace = new VerificationTrace();
        const proofBundle = verifyQIDigitalBundle(
            {
                trust: withBodies.anchor,
                stationProof: withBodies.proof,
                documents: allDocs,
                at: AT,
                evseId: 'DE*GEF*E2*1',
            },
            trace,
        );
        expect(trace.steps[0]).toMatchObject({ id: 'qi.bundle', result: 'valid', counted: 4 });
        expect(trace.steps[0]?.children?.filter(step => step.id === 'qi.document').map(step => step.inputDigest)).toEqual(
            proofBundle.documents.map(doc => doc.digest),
        );
        expect(proofBundle.trustSource).toBe('station-proof');
        expect(proofBundle.complianceLevel).toBe('full-metrological-chain');
        expect(proofBundle.validUntil).toBe(Date.parse('2026-12-20T20:18:45.000Z'));

        // POIClient.qiDigital requests ?conformityAssessmentBodyIds=PTB&calibrationLaboratoryIds=EM-LAB automatically
        const requestedUrls: string[] = [];
        const client = new POIClient(withBodies.anchor, {
            fetch: async (url: string): Promise<{ ok: boolean; status: number; text(): Promise<string> }> => {
                await Promise.resolve();
                requestedUrls.push(url);
                return {
                    ok: true,
                    status: 200,
                    text: async (): Promise<string> => {
                        await Promise.resolve();
                        return canonicalJSON(withBodies.proof);
                    },
                };
            },
        });
        const liveChecked = await client.qiDigital({ evseId: 'DE*GEF*E2*1' }, allDocs, { at: AT });
        expect(requestedUrls).toEqual([
            'https://hub.example/poi/RNs/QA/EVSEs/DE*GEF*E2*1/proof?conformityAssessmentBodyIds=PTB&calibrationLaboratoryIds=EM-LAB',
        ]);
        expect(liveChecked.bundle.complianceLevel).toBe('full-metrological-chain');
    });
});
