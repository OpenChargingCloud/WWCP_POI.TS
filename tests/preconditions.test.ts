import { describe, expect, it } from 'vitest';

import { rich } from './richNetwork.ts';

import { hash } from '../src/crypto/hash.ts';
import { toHex } from '../src/encoding/text.ts';
import { applyChangeSet } from '../src/history/apply.ts';
import { ChangeSet, CHANGE_SET_CONTEXT, changeSetIdentification } from '../src/history/changeSet.ts';
import { PRECONDITION_CONTEXT } from '../src/history/preconditions.ts';
import { canonicalJSONBytes } from '../src/json/canonical.ts';
import { etagToJSON } from '../src/etags.ts';
import { RoamingNetwork } from '../src/network/roamingNetwork.ts';
import type { JSONObject, JSONValue } from '../src/json/value.ts';

// The preconditions of change sets (SPECIFICATION.md section 4, preconditions.ts): the ETag an entity must still have in
// the version a change set is applied to, over its representation as the roaming network embeds it. The ETags below are
// those WWCP_POI3 at 9634070 took as the ETags of these entities of QA, the after ETags those WWCP_POI3 at 9634070
// calculated for the change (S5).

const AT = '2026-11-05T10:00:00.000Z';
const QA = RoamingNetwork.parse(rich());
const AFTER = [
    '66ee71f548b4fb97ecd2b7d8c47fe2ded64dd105bd72c7b1e7baa370027f2692',
    'dadc966f4f646ab71aa86f176a13d672006ffaba8f169ef4f09c24b9f08db76d',
] as const;
const POOL = 'dbc50768dc80075afbb33f104c1b6dd733202e0276c3cf44fe003671ddd47cce';

const change = {
    kind: 'UpdateProperty',
    entityType: 'ChargingStation',
    entityId: 'DE*GEF*S2',
    propertyName: 'description',
    newValue: { en: 'Two' },
};

/** A change set of the given change at AT with the given preconditions, unsigned, leading to the version of the given ETags, else to the one before. */
function changeSetOf(preconditions: JSONValue, after?: readonly [string, string], changes: JSONObject[] = [change]): ChangeSet {
    const beforeETags = QA.changeSetETags().map(eTag => etagToJSON(eTag));
    const json: JSONObject = {
        '@context': CHANGE_SET_CONTEXT,
        roamingNetworkId: QA.id,
        createdAt: AT,
        changes,
        preconditions,
        beforeETags,
        afterETags:
            after === undefined
                ? beforeETags
                : [
                      ['json', 'sha256', 'hex', after[0]],
                      ['cbor', 'sha256', 'hex', after[1]],
                  ],
    };

    json['@id'] = changeSetIdentification(json);

    return ChangeSet.parse(json);
}

/** Why the change set of the given preconditions is refused, word for word; 'taken' when it leads to the version WWCP_POI3 calculated. */
function outcome(preconditions: JSONValue, changes?: JSONObject[], after: readonly [string, string] = AFTER): string {
    try {
        applyChangeSet(QA, changeSetOf(preconditions, after, changes), { checkOwnership: false });
    } catch (e) {
        return e instanceof Error ? e.message : String(e);
    }
    return 'taken';
}

/** The JSON of a change set of the change at AT with the given preconditions, if any, unsigned, leading to the version before. */
function plainJSON(preconditions?: JSONValue): JSONObject {
    const beforeETags = QA.changeSetETags().map(eTag => etagToJSON(eTag));
    const json: JSONObject = {
        '@context': CHANGE_SET_CONTEXT,
        roamingNetworkId: QA.id,
        createdAt: AT,
        changes: [change],
        beforeETags,
        afterETags: beforeETags,
    };
    if (preconditions !== undefined) json['preconditions'] = preconditions;
    return json;
}

/** Why a change set of the given preconditions is refused when read, identified by the SHA-256 of its canonical JSON as given. */
function readAsGiven(preconditions: JSONValue): string {
    const json = plainJSON(preconditions);
    json['@id'] = toHex(hash('sha256', canonicalJSONBytes(json)));
    try {
        ChangeSet.parse(json);
    } catch (e) {
        return e instanceof Error ? e.message : String(e);
    }
    return 'read';
}

const pre = (entityType: string, entityId: string, digest: string, format = 'json', algorithm = 'sha256'): JSONObject => ({
    entityType,
    entityId,
    eTag: [format, algorithm, 'hex', digest],
});

const NOT_FIT = 'The change set does not fit this version of the roaming network: ';

describe('Preconditions', () => {
    it('hold for an entity of every kind, as the roaming network embeds it, with everything it embeds', () => {
        for (const precondition of [
            pre('RoamingNetwork', 'QA', '25bb1347c0ca8171e261c82f1a4e9c8065636c03f4f190969fca7728a7476cd5'),
            pre('ChargingStationOperator', 'DE*GEF', '83d3f0e669ed17ba299dc4079cee064c99636642af696d4fd3260c2ae3d61df0'),
            pre('ChargingPool', 'DE*GEF*P1', POOL),
            pre('ChargingStation', 'DE*GEF*S1', 'df40e58438f54603e9aa4f674e6313061d94cdfbcc233a4b50c45aaf2dde6665'),
            pre('EVSE', 'DE*GEF*E1*1', '4c18f43f1c8568df60d5bd3495fdb86ed13f87fc93d717f234a0ce367d837d16'),
            pre('ConformityCertificate', 'PTB:2026-0017', 'd82bba459c8f2f6042a9871d4f272647367eae5066f0f8771320ed959c6ba073'),
            pre('EVSEGroup', 'DE*GDF*EG_FAV', '8436ccee6217c9ec13380970ab69ef7fe8bbba3e4584ae52259b4fdcd71fff4f'),
            pre('GridConnectionPoint', 'gcp-1', '5207a8f57d31a28df599436e8840c68f90be7ef8813e2c7e62dee097fc339dd1'),
            pre('ParkingProduct', 'P1', 'e30df4421eacfaa06624ac1be72a71dd8117055c2be31f8b9580b853d17d730d'),
        ])
            expect(outcome([precondition])).toBe('taken');
    });

    it('of every format and hash algorithm, an entity named in any spelling its type considers equal', () => {
        expect(
            outcome([
                pre('ChargingPool', 'DE*GEF*P1', '025b700ddddcec5274ea58f73b0deef7a2dcb8b10c12620316cc7b62efa8570d', 'cbor'),
            ]),
        ).toBe('taken');
        expect(
            outcome([
                pre(
                    'ChargingPool',
                    'DE*GEF*P1',
                    'f790636a405a99de9428f4fbe335addfe80d188cb1e33e77ff5f45b5d1e88401dadee12dcd68b23d3cc5455d469f1d2f4635ad421286ebf60071ad5dd1c09d31',
                    'cbor',
                    'sha512',
                ),
            ]),
        ).toBe('taken');

        // Section 8.3 is stricter than the legacy WWCP_POI3 reader, which used the JSON digest here.
        expect(outcome([pre('ChargingPool', 'DE*GEF*P1', POOL, 'effectiveTree')])).toContain('Invalid precondition 0');

        expect(outcome([pre('ChargingPool', 'DEGEFP1', POOL)])).toBe('taken');

        // Its texts trimmed, as WWCP_POI3 reads them (ParseMandatoryText).
        expect(outcome([pre('ChargingPool', ' DE*GEF*P1 ', POOL)])).toBe('taken');
        expect(outcome([pre('ChargingPool', '\tDE*GEF*P1\n', POOL)])).toBe('taken');
        expect(outcome([pre(' ChargingPool ', 'DE*GEF*P1', POOL)])).toBe('taken');

        // Checked against the version before the change set, also for the entity it changes.
        expect(
            outcome(
                [pre('ChargingPool', 'DE*GEF*P1', POOL)],
                [
                    {
                        kind: 'UpdateProperty',
                        entityType: 'ChargingPool',
                        entityId: 'DE*GEF*P1',
                        propertyName: 'description',
                        newValue: { en: 'One' },
                    },
                ],
                [
                    'a33d6d1306078a27c8e9ce214e5654e8b6c2a1e91f137027a88c97ac371a5cbf',
                    'a63874bc76653d82762dd36b7537f83a13e09d87a01b1043c0ad16ce57690f84',
                ],
            ),
        ).toBe('taken');
    });

    it('refused in the words of WWCP_POI3 where they do not hold', () => {
        expect(
            outcome([pre('ChargingPool', 'DE*GEF*P1', 'df40e58438f54603e9aa4f674e6313061d94cdfbcc233a4b50c45aaf2dde6665')]),
        ).toBe(
            `${NOT_FIT}Precondition 0: the ChargingPool 'DE*GEF*P1' changed, it no longer has the ETag json:sha256:hex:df40e58438f54603e9aa4f674e6313061d94cdfbcc233a4b50c45aaf2dde6665!`,
        );
        expect(outcome([pre('ChargingPool', 'DE*GEF*P1', POOL), pre('ChargingStation', 'DE*GEF*S1', POOL)])).toBe(
            `${NOT_FIT}Precondition 1: the ChargingStation 'DE*GEF*S1' changed, it no longer has the ETag json:sha256:hex:${POOL}!`,
        );
        expect(outcome([pre('ChargingPool', 'DE*GEF*P9', POOL)])).toBe(
            `${NOT_FIT}Precondition 0: the ChargingPool 'DE*GEF*P9' does not exist!`,
        );
        expect(outcome([pre('ChargingPool', 'de*gef*p1', POOL)])).toBe(
            `${NOT_FIT}Precondition 0: the ChargingPool 'de*gef*p1' does not exist!`,
        );

        // Neither what a change set does not address on its own, nor a model, which is unique within its manufacturer only.
        expect(outcome([pre('EnergyMeter', 'DE*GEF*M1*1', POOL)])).toBe(
            `${NOT_FIT}Precondition 0: the EnergyMeter 'DE*GEF*M1*1' does not exist!`,
        );
        expect(outcome([pre('ChargingStationModel', 'GD-AC44', POOL)])).toBe(
            `${NOT_FIT}Precondition 0: the ChargingStationModel 'GD-AC44' does not exist!`,
        );

        // Nothing left of a text, as of an empty one: read, as WWCP_POI3 reads it, but no entity has it.
        expect(outcome([pre('ChargingPool', '', POOL)])).toBe(`${NOT_FIT}Precondition 0: the ChargingPool '' does not exist!`);
        expect(outcome([pre('ChargingPool', '   ', POOL)])).toBe(`${NOT_FIT}Precondition 0: the ChargingPool '' does not exist!`);
        expect(outcome([pre(' ', 'DE*GEF*P1', POOL)])).toBe(`${NOT_FIT}Precondition 0: the  'DE*GEF*P1' does not exist!`);
    });

    it('read as WWCP_POI3 reads them in a change set', () => {
        const read = (preconditions: JSONValue): string => {
            try {
                changeSetOf(preconditions);
            } catch (e) {
                return e instanceof Error ? e.message : String(e);
            }
            return 'read';
        };

        const good = pre('ChargingPool', 'DE*GEF*P1', POOL);

        expect(read([{ '@context': 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/precondition/v1', ...good }])).toBe(
            'read',
        );
        expect(read([])).toBe('read');

        // Another property, too, which WWCP_POI3 at c94c762 takes and leaves out (identified without it, it takes it).
        for (const invalid of [
            { ...good, '@context': 'x' },
            { entityType: 'ChargingPool', entityId: 'DE*GEF*P1' },
            { entityId: 'DE*GEF*P1', eTag: good['eTag'] as JSONValue },
            { ...good, entityId: 5 },
            { ...good, eTag: ['json', 'sha256', 'base64', 'AAAA'] },
            { ...good, eTag: ['json', 'sha256', 'hex', 'abcd'] },
            { ...good, eTag: ['xml', 'sha256', 'hex', POOL] },
            { ...good, eTag: `json:sha256:hex:${POOL}` },
            { ...good, colour: 'red' },
            'DE*GEF*P1',
        ] as JSONValue[])
            expect(read([good, invalid])).toBe('Invalid precondition 1!');

        expect(read(good)).toBe('The preconditions must be a JSON array!');
    });

    it('a change set identified by them as WWCP_POI3 writes them again: trimmed, without a context or another property, none of none', () => {
        const good = pre('ChargingPool', 'DE*GEF*P1', POOL);

        // The identifications of these change sets, of QA of the run of WWCP_POI 9634070: as WWCP_POI3 at 76d3653 gave them of
        // the run of that time (ZProbePreconditions), the rule unchanged; at 9634070 it reads the change sets of these tests
        // identified so.
        expect(changeSetIdentification(plainJSON([good]))).toBe(
            'da5f5c0a548fe605a8601d5acaa39fa2677f0c2c7569e937d2cb49c22abe3c87',
        );

        for (const precondition of [
            { ...good, entityId: ' DE*GEF*P1 ' },
            { ...good, entityId: '\tDE*GEF*P1\n' },
            { ...good, entityId: '\u00a0DE*GEF*P1\u2003' },
            { ...good, entityType: ' ChargingPool ' },
            { '@context': PRECONDITION_CONTEXT, ...good },
            { '@context': PRECONDITION_CONTEXT, ...good, entityId: ' DE*GEF*P1' },
            { ...good, colour: 'red' },
        ])
            expect(changeSetIdentification(plainJSON([precondition]))).toBe(
                'da5f5c0a548fe605a8601d5acaa39fa2677f0c2c7569e937d2cb49c22abe3c87',
            );

        expect(changeSetIdentification(plainJSON([good, { '@context': PRECONDITION_CONTEXT, ...good }]))).toBe(
            '634deae7f987358637d455252fa585440c1171d613435e7cdc635d5142797031',
        );
        expect(changeSetIdentification(plainJSON([{ ...good, entityId: '' }]))).toBe(
            'eaddd7f3aa6352cebe91e6540c48a6cc1fdbd51aea5d7c53e06b5b57e64a888e',
        );
        expect(changeSetIdentification(plainJSON([{ ...good, entityId: '   ' }]))).toBe(
            'eaddd7f3aa6352cebe91e6540c48a6cc1fdbd51aea5d7c53e06b5b57e64a888e',
        );
        expect(changeSetIdentification(plainJSON([]))).toBe('06c2666fb3fff0084cb080188b97da6b0fabe8bf88eb222e43f8e9e15b923623');
        expect(changeSetIdentification(plainJSON())).toBe('06c2666fb3fff0084cb080188b97da6b0fabe8bf88eb222e43f8e9e15b923623');

        // Identified by them as given, refused in the words of WWCP_POI3.
        expect(readAsGiven([{ ...good, entityId: ' DE*GEF*P1 ' }])).toBe(
            "The change set 'ac77442293d10ed845418af5a0dd85de24aab7736a05aedd5d1603c4395c2ce8' is not identified by its content, 'da5f5c0a548fe605a8601d5acaa39fa2677f0c2c7569e937d2cb49c22abe3c87'!",
        );
        expect(readAsGiven([{ '@context': PRECONDITION_CONTEXT, ...good }])).toBe(
            "The change set '1d880798139e78dd69466d608a03813e2e5d70eac761dda9159dceffdad8344b' is not identified by its content, 'da5f5c0a548fe605a8601d5acaa39fa2677f0c2c7569e937d2cb49c22abe3c87'!",
        );
        // Another property refused before the identification, as WWCP_POI3 with the change proposed for it refuses it.
        expect(readAsGiven([{ ...good, colour: 'red' }])).toBe('Invalid precondition 0!');
        expect(readAsGiven([])).toBe(
            "The change set '9c149a919e92c475cb59161538d7c3d29e3c83490c08d45e70089f3a422f8cb3' is not identified by its content, '06c2666fb3fff0084cb080188b97da6b0fabe8bf88eb222e43f8e9e15b923623'!",
        );

        // Signed as identified, as WWCP_POI3 writes it again (ToJSON(Embedded: true, IncludeSignatures: false)).
        const signature = { algorithm: 'Ed25519', keyId: 'DE*GEF', value: 'AAAA' };
        const parsed = (preconditions?: JSONValue): ChangeSet => {
            const json = plainJSON(preconditions);
            json['@id'] = changeSetIdentification(json);
            return ChangeSet.parse(json);
        };

        expect(parsed([{ '@context': PRECONDITION_CONTEXT, ...good, entityId: ' DE*GEF*P1' }]).signingBytes(signature)).toEqual(
            parsed([good]).signingBytes(signature),
        );
        expect(parsed([]).signingBytes(signature)).toEqual(parsed().signingBytes(signature));
    });
});
