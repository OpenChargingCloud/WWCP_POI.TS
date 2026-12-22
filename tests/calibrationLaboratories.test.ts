import { createPrivateKey, sign } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { defined } from './helpers.ts';
import { specification } from './conformance.ts';

import { checkOwnership } from '../src/history/apply.ts';
import { ChangeSet, CHANGE_SET_CONTEXT, changeSetIdentification, type ChangeSetSignature } from '../src/history/changeSet.ts';
import { etagToJSON } from '../src/etags.ts';
import { without, type JSONObject } from '../src/json/value.ts';
import { RoamingNetwork, ROAMING_NETWORK_CONTEXT } from '../src/network/roamingNetwork.ts';
import { SigningKeyCertificate } from '../src/proofs/signingKeyCertificate.ts';

// Calibration laboratories as SPECIFICATION.md 2 and 4.1 of WWCP_POI 9634070 read them, and as CalibrationLaboratoryTests of
// WWCP_POI3 at 9634070 checks them: their accreditations, read and held once in a network; the usages of their keys; the
// roaming network operator changing the accreditations, the laboratory everything else. Every sentence below is the one
// WWCP_POI3 gives for the same content. Signed with the Ed25519 keys of section 6, whose private seeds the specification gives.

const CREATED = '2026-01-01T00:00:00.000Z';
const T0 = '2026-10-26T09:00:00.000Z';

const key = (keyId: string): { id: string; cose: string; seed: string } => {
    const vector = defined(
        specification.signatures.find(signature => signature.keyId.startsWith(keyId)),
        `The key ${keyId} of section 6`,
    );
    return { id: vector.keyId, cose: vector.coseKey, seed: defined(vector.privateSeed, `The private seed of ${keyId}`) };
};

const RNO_IDENTITY = key('1ef48003');
const RNO = key('06c3b3e2');
const LAB = key('a287cebc');
const LAB_IDENTITY = key('8cb46c0f');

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

const certificate: JSONObject = {
    roamingNetworkOperatorId: 'DE*RNO',
    signingKey: { '@id': RNO.id, key: RNO.cose, usages: ['party'] },
    signedAt: CREATED,
    algorithm: 'Ed25519',
    keyId: RNO_IDENTITY.id,
    value: 'AA==',
};
certificate['value'] = signedBy(RNO_IDENTITY.seed, SigningKeyCertificate.parse(certificate).signingBytes());

/** The accreditation of the DAkkS, for charging stations and energy meters from 2026 to 2031, changed by `extra`. */
const dakks = (number = 'D-K-15071-01-00', extra: JSONObject = {}): JSONObject => ({
    accreditationBody: 'DAkkS',
    number,
    standard: 'ISO/IEC 17025:2017',
    itemTypes: ['ChargingStation', 'EnergyMeter'],
    scope: { en: 'Electrical energy meters, charging stations' },
    scopeURL: 'https://www.dakks.de/as/ast/d/D-K-15071-01-00.pdf',
    validFrom: CREATED,
    validUntil: '2031-01-01T00:00:00.000Z',
    ...extra,
});

/** A calibration laboratory of the given accreditations and properties, without keys. */
const laboratory = (id: string, accreditations: JSONObject[], extra: JSONObject = {}): JSONObject => ({
    '@id': id,
    name: { en: `${id} test laboratory` },
    accreditations,
    created: CREATED,
    lastChange: CREATED,
    ...extra,
});

/** EM-LAB, accredited by the DAkkS, with the keys of section 6. */
const emLab = (signingKeyUsages?: string[]): JSONObject =>
    laboratory('EM-LAB', [dakks()], {
        signingKeys: [{ '@id': LAB.id, key: LAB.cose, ...(signingKeyUsages === undefined ? {} : { usages: signingKeyUsages }) }],
        identityKeys: [{ '@id': LAB_IDENTITY.id, key: LAB_IDENTITY.cose }],
    });

const networkOf = (laboratories: JSONObject[], bodies?: JSONObject[]): JSONObject => ({
    '@context': ROAMING_NETWORK_CONTEXT,
    '@id': 'rn1',
    operator: {
        '@id': 'DE*RNO',
        identityKeys: [{ '@id': RNO_IDENTITY.id, key: RNO_IDENTITY.cose }],
        signingKeyCertificates: [certificate],
        created: CREATED,
        lastChange: CREATED,
    },
    ...(bodies === undefined ? {} : { conformityAssessmentBodies: bodies }),
    ...(laboratories.length === 0 ? {} : { calibrationLaboratories: laboratories }),
    created: CREATED,
    lastChange: CREATED,
});

const refusal = (json: JSONObject): string => {
    try {
        RoamingNetwork.parse(json);
    } catch (e) {
        return e instanceof Error ? e.message : String(e);
    }
    return 'taken';
};

/** The refusal of EM-LAB holding the DAkkS accreditation changed by `extra`, without `left`, after the accreditation as given. */
const accreditationRefusal = (extra: JSONObject, left?: string): string => {
    const given = left === undefined ? dakks(undefined, extra) : without(dakks(undefined, extra), left);
    const error = refusal(networkOf([laboratory('EM-LAB', [given])]));
    const prefix = `Invalid accreditation '${JSON.stringify(given)}': `;

    return error.startsWith(prefix) ? error.slice(prefix.length) : error;
};

describe('The accreditations of a calibration laboratory, as Accreditation.TryParse of WWCP_POI3 reads them', () => {
    it('refuses an accreditation not read as section 4.1 says', () => {
        expect(refusal(networkOf([laboratory('EM-LAB', [dakks()])]))).toBe('taken');

        expect(accreditationRefusal({ level: 'gold' })).toBe("An accreditation has no property 'level'!");
        expect(accreditationRefusal({}, 'number')).toBe(
            'An accreditation needs its accreditation body, its number, its standard, the types of items it covers, and when it begins and stops holding!',
        );
        expect(accreditationRefusal({ itemTypes: ['EnergyMeter', 'ChargingStation'] })).toBe(
            "The types of items of the accreditation 'D-K-15071-01-00' of 'DAkkS' are written in their ordinal order!",
        );
        expect(accreditationRefusal({ itemTypes: ['GridConnectionPoint'] })).toBe(
            "The given JSON representation of an accreditation is invalid: The type of item 'GridConnectionPoint' of the accreditation 'D-K-15071-01-00' of 'DAkkS' is unknown: it is 'ChargingStation' or 'EnergyMeter'! (Parameter 'ItemTypes')",
        );
        expect(accreditationRefusal({ itemTypes: ['EnergyMeter', 'EnergyMeter'] })).toBe(
            "The given JSON representation of an accreditation is invalid: The accreditation 'D-K-15071-01-00' of 'DAkkS' names each type of item once! (Parameter 'ItemTypes')",
        );
        expect(accreditationRefusal({ standard: 'ISO/IEC 17025:2005' })).toBe(
            "The given JSON representation of an accreditation is invalid: The standard 'ISO/IEC 17025:2005' of the accreditation 'D-K-15071-01-00' of 'DAkkS' is unknown: it is one of 'ISO/IEC 17025:2017'! (Parameter 'Standard')",
        );
        expect(accreditationRefusal({ validFrom: '2026-01-01T00:00:00Z' })).toBe(
            "The validFrom of an accreditation must be written as yyyy-MM-ddTHH:mm:ss.fffZ, not '2026-01-01T00:00:00Z'!",
        );
        expect(accreditationRefusal({ number: ' D-K-1' })).toBe(
            "The given JSON representation of an accreditation is invalid: The number ' D-K-1' of an accreditation of 'DAkkS' must be a nonempty text without leading or trailing white space! (Parameter 'Number')",
        );
        expect(accreditationRefusal({ accreditationBody: 'DAkkS ' })).toBe(
            "The given JSON representation of an accreditation is invalid: The accreditation body 'DAkkS ' of an accreditation must be a nonempty text without leading or trailing white space! (Parameter 'AccreditationBody')",
        );
    });

    it('refuses an accreditation ending as or before it begins, and takes one ending a millisecond after', () => {
        const ending =
            "The given JSON representation of an accreditation is invalid: The accreditation 'D-K-15071-01-00' of 'DAkkS' must begin to hold before it stops holding! (Parameter 'ValidUntil')";

        expect(accreditationRefusal({ validUntil: '2025-01-01T00:00:00.000Z' })).toBe(ending);
        expect(accreditationRefusal({ validUntil: CREATED })).toBe(ending);
        expect(accreditationRefusal({ validUntil: '2026-01-01T00:00:00.001Z' })).toBe('taken');
    });

    it('refuses accreditations out of the ordinal order of their accreditation body, then their number', () => {
        const inOrder = [dakks('D-K-1'), dakks('D-K-2'), { ...dakks('1'), accreditationBody: 'UKAS' }];

        expect(refusal(networkOf([laboratory('EM-LAB', inOrder)]))).toBe('taken');
        expect(refusal(networkOf([laboratory('EM-LAB', [dakks('D-K-2'), dakks('D-K-1')])]))).toBe(
            "The accreditations of the calibration laboratory 'EM-LAB' are written in the ordinal order of their accreditation body, then their number!",
        );
        expect(refusal(networkOf([laboratory('EM-LAB', [{ ...dakks('1'), accreditationBody: 'UKAS' }, dakks('D-K-1')])]))).toBe(
            "The accreditations of the calibration laboratory 'EM-LAB' are written in the ordinal order of their accreditation body, then their number!",
        );
    });

    it('holds an accreditation once in a network, its body and number compared without case, in one laboratory or in two', () => {
        expect(refusal(networkOf([laboratory('EM-LAB', [dakks(), dakks('d-k-15071-01-00')])]))).toBe(
            "The given JSON representation of a calibration laboratory is invalid: The accreditation 'd-k-15071-01-00' of 'DAkkS' of the calibration laboratory 'EM-LAB' must not be given twice! (Parameter 'Accreditations')",
        );
        expect(refusal(networkOf([laboratory('EM-LAB', [dakks()]), laboratory('PTB-LAB', [dakks('D-K-15071-01-00')])]))).toBe(
            "The given JSON representation of a roaming network is invalid: The accreditation 'D-K-15071-01-00' of 'DAkkS' of the calibration laboratory 'PTB-LAB' is one of the calibration laboratory 'EM-LAB' already! (Parameter 'CalibrationLaboratories')",
        );
        expect(refusal(networkOf([laboratory('EM-LAB', [dakks()]), laboratory('PTB-LAB', [dakks('D-K-15071-02-00')])]))).toBe(
            'taken',
        );
    });
});

describe('The keys of a calibration laboratory sign its certificates (SPECIFICATION.md 4.1)', () => {
    it('lets a signing key of a laboratory name only party and calibrationCertificates', () => {
        expect(refusal(networkOf([emLab(['calibrationCertificates', 'party'])]))).toBe('taken');
        expect(refusal(networkOf([emLab()]))).toBe('taken');
        expect(refusal(networkOf([emLab(['infrastructure'])]))).toBe(
            `The given JSON representation of a calibration laboratory is invalid: The signing key '${LAB.id}' of the calibration laboratory 'EM-LAB' may not name the usage 'infrastructure'!`,
        );
    });

    it('lets no other party name calibrationCertificates', () => {
        const body = (usages: string[]): JSONObject => ({
            '@id': 'PTB',
            name: { en: 'PTB' },
            signingKeys: [{ '@id': LAB.id, key: LAB.cose, usages }],
            identityKeys: [{ '@id': LAB_IDENTITY.id, key: LAB_IDENTITY.cose }],
            created: CREATED,
            lastChange: CREATED,
        });

        expect(refusal(networkOf([], [body(['certificates'])]))).toBe('taken');
        expect(refusal(networkOf([], [body(['calibrationCertificates'])]))).toBe(
            `The given JSON representation of a conformity assessment body is invalid: The signing key '${LAB.id}' of the conformity assessment body 'PTB' may not name the usage 'calibrationCertificates'!`,
        );
    });
});

describe('The roaming network operator changes the accreditations, the laboratory the rest (SPECIFICATION.md 4.1)', () => {
    const before = RoamingNetwork.parse(networkOf([emLab()]));

    /** A change set of the given changes, created at T0, signed by the given keys of section 6. */
    const changeSetOf = (
        changes: JSONObject[],
        signers: ReadonlyArray<{ readonly id: string; readonly seed: string }>,
    ): ChangeSet => {
        const eTags = before.changeSetETags().map(eTag => etagToJSON(eTag));
        const json: JSONObject = {
            '@context': CHANGE_SET_CONTEXT,
            roamingNetworkId: 'rn1',
            createdAt: T0,
            changes,
            beforeETags: eTags,
            afterETags: eTags,
        };
        json['@id'] = changeSetIdentification(json);
        const unsigned = ChangeSet.parse(json);
        json['signatures'] = signers.map(signer => {
            const signature: ChangeSetSignature = { algorithm: 'Ed25519', keyId: signer.id, value: '' };
            return { ...signature, value: signedBy(signer.seed, unsigned.signingBytes(signature)) };
        });
        return ChangeSet.parse(json);
    };

    const owners = (changes: JSONObject[], ...signers: Array<{ readonly id: string; readonly seed: string }>): string => {
        try {
            checkOwnership(before, changeSetOf(changes, signers));
        } catch (e) {
            return e instanceof Error ? e.message : String(e);
        }
        return 'signed';
    };

    const accreditations = {
        kind: 'UpdateProperty',
        entityType: 'CalibrationLaboratory',
        entityId: 'EM-LAB',
        propertyName: 'accreditations',
        oldValue: [dakks()],
        newValue: [dakks('D-K-15071-02-00')],
    };
    const telephone = {
        kind: 'UpdateProperty',
        entityType: 'CalibrationLaboratory',
        entityId: 'EM-LAB',
        propertyName: 'telephone',
        newValue: '+49 3641 1234',
    };

    it('leaves the accreditations of a laboratory to the roaming network operator: no laboratory declares itself accredited', () => {
        expect(owners([accreditations], LAB)).toBe(
            "Change 0: UpdateProperty of the CalibrationLaboratory 'EM-LAB' ('accreditations') needs a signature by a signing key of the roaming network operator 'DE*RNO'!",
        );
        expect(owners([accreditations], RNO)).toBe('signed');
    });

    it('leaves everything else of a laboratory with keys to the laboratory', () => {
        expect(owners([telephone], LAB)).toBe('signed');
        expect(owners([telephone], RNO)).toMatch(
            /^Change 0: UpdateProperty of the CalibrationLaboratory 'EM-LAB' \('telephone'\) needs a signature by a signing key of the CalibrationLaboratory 'EM-LAB'/u,
        );
    });

    it('leaves adding and removing a laboratory to the roaming network operator', () => {
        const remove = { kind: 'Remove', entityType: 'CalibrationLaboratory', entityId: 'EM-LAB', oldValue: emLab() };

        expect(owners([remove], RNO)).toBe('signed');
        expect(owners([remove], LAB)).toBe(
            "Change 0: Remove of the CalibrationLaboratory 'EM-LAB' needs a signature by a signing key of the roaming network operator 'DE*RNO'!",
        );
    });
});
