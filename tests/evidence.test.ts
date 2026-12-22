import { VerificationBudget } from '../src/verificationBudget.ts';
import { verifyCheckpointLine } from '../src/verifier/checkpoints.ts';
import type { Checkpoint } from '../src/history/checkpoint.ts';
import { check } from '../src/errors.ts';
import { VerificationTrace } from '../src/verificationTrace.ts';
import { describe, expect, it } from 'vitest';

import { asText, defined, readJSON } from './helpers.ts';
import { anchor, witnesses } from './qa.ts';

import { parseEvidence, verifyEvidence } from '../src/verifier/evidence.ts';
import { verifyChargingStation, verifyPriceStatements } from '../src/verifier/chargingStation.ts';
import { ChargingStationProof } from '../src/proofs/stationProof.ts';
import { PriceStatement, priceStatementsRoot } from '../src/proofs/priceStatement.ts';
import { CheckpointProof } from '../src/history/checkpoint.ts';
import { POIPublicKey } from '../src/keys.ts';
import { RoamingNetwork } from '../src/network/roamingNetwork.ts';
import { parseTimestamp, toTimestamp } from '../src/common.ts';
import { clone, get, isArray, isObject, type JSONArray, type JSONObject, type JSONValue } from '../src/json/value.ts';
import { Decimal } from '../src/json/decimal.ts';

// Example A10: what a driver's app keeps of a session at DE*GEF*E1*1, driver/evidence-DE_GEF_E1_1.json as the C# example
// wrote it, and checks months later, offline, against the witnesses it trusts only.

const json = readJSON('driver/evidence-DE_GEF_E1_1.json') as JSONObject;
const evidence = parseEvidence(json);
const started = parseTimestamp(evidence.chargingStarted);

/** The EVSE DE*GEF*E1*1 in a copy of a station proof, wherever the proof gives it. */
function evseOf(proof: JSONValue): JSONObject | undefined {
    if (isArray(proof)) return proof.map(evseOf).find(found => found !== undefined);

    if (!isObject(proof)) return undefined;

    return proof['@id'] === 'DE*GEF*E1*1' && proof['maxPower'] !== undefined
        ? proof
        : Object.values(proof)
              .map(evseOf)
              .find(found => found !== undefined);
}

describe('Example A10: the evidence of a charging session, months later', () => {
    it('reports the station and tariff without inventing publication when optional proofs are absent', () => {
        const bare = clone(json);
        delete bare['checkpoints'];
        delete bare['commitProof'];
        delete bare['priceStatementProofs'];
        const result = new VerificationBudget({ limits: { maxCheckpoints: 0 } }).run(() => verifyEvidence(parseEvidence(bare)));
        expect(result.versionCheckpoint).toBeUndefined();
        expect(result.statementCheckpoints.size).toBe(0);
        expect(result.checkpoints).toEqual([]);
    });

    it('counts supplied checkpoints and price proofs before station verification', () => {
        for (const limits of [{ maxCheckpoints: 1 }, { maxPriceStatements: 0 }]) {
            const budget = new VerificationBudget({ limits });
            expect(check(() => budget.run(() => verifyEvidence(evidence)))).toMatchObject({
                ok: false,
                incomplete: true,
                reasonCode: 'RESOURCE_LIMIT_EXCEEDED',
            });
            expect(budget.usage.signatureVerifications).toBe(0);
        }
    });

    it.each([
        ['commit checkpoint', 0, true, 'proof of the commit'],
        ['price checkpoint', 1, true, 'proof of a price statement'],
        ['earlier checkpoint', 0, false, 'was made after'],
    ] as const)('rejects a missing %s even when the remaining checkpoint verifies', (_, remove, keepCommit, message) => {
        const changed = clone(json);
        (changed['checkpoints'] as JSONArray).splice(remove, 1);
        if (!keepCommit) delete changed['commitProof'];
        const trace = new VerificationTrace();
        const result = check(() => verifyEvidence(parseEvidence(changed), { witnesses, requiredWitnesses: 2 }, trace));
        expect(result).toMatchObject({ ok: false, reasonCode: 'CHECKPOINT_MISSING' });
        if (!result.ok) expect(result.error).toContain(message);
        expect(trace.steps[0]).toMatchObject({ result: 'invalid', reasonCode: 'CHECKPOINT_MISSING' });
    });

    it('refuses a session without any price at the signed start', () => {
        expect(check(() => verifyEvidence({ ...evidence, priceStatements: [] }))).toMatchObject({
            ok: false,
            reasonCode: 'PRICE_MISSING',
        });
    });

    it('proves the station, its tariff and the price that applied as charging began, witnessed (a to e)', () => {
        const trace = new VerificationTrace();
        const verified = verifyEvidence(evidence, { witnesses, requiredWitnesses: 2 }, trace);
        expect(trace.steps[0]).toMatchObject({ id: 'session.evidence', result: 'valid' });
        expect(trace.steps[0]?.children?.filter(step => step.id === 'checkpoint.verify')).toHaveLength(2);

        // a) Checkpoints 4 and 5, signed by the quorum of OCC with its keys as the station proof gives them, and by both witnesses.
        expect(
            verified.checkpoints.map(
                ({ checkpoint, signatures }) =>
                    `Checkpoint ${checkpoint.sequence}: revision ${checkpoint.revision}, signed by ${signatures.signedBy.join(', ')}, witnessed by ${signatures.witnessedBy.join(', ')}`,
            ),
        ).toEqual([
            'Checkpoint 4: revision 15, signed by AlphaOrg, BetaOrg, GammaOrg, witnessed by calibration.example, association.example',
            'Checkpoint 5: revision 16, signed by AlphaOrg, BetaOrg, GammaOrg, witnessed by calibration.example, association.example',
        ]);

        // b) As charging began: the station proof attested, the price statement valid.
        expect(toTimestamp(started)).toBe('2026-12-20T20:11:50.534Z');
        expect(verified.station.attestedBy).toEqual(['AlphaOrg', 'BetaOrg', 'GammaOrg']);

        // c) Revision 15, the version of the station proof: in checkpoint 4, witnessed.
        expect(verified.station.revision).toBe(15);
        expect(defined(verified.versionCheckpoint).sequence).toBe(4);

        // d) The price statement, sequence 2: after checkpoint 4, before checkpoint 5, witnessed.
        const price = defined(verified.prices.get('EVSE:DE*GEF*E1*1'));
        const statement = defined(verified.statementCheckpoints.get(price.digest));
        expect(price.statement.sequence).toBe(2);
        expect(defined(statement.after).sequence).toBe(4);
        expect(statement.namedBy.sequence).toBe(5);

        // e) What applied: the station and its energy meter, with their manufacturers and models as the proof gives them, the
        //    key of the meter, the tariff and the price of the statement; as C# printed them.
        const station = verified.station;
        const meter = defined(station.evses.find(evse => evse['@id'] === 'DE*GEF*E1*1'))['energyMeter'] as JSONObject;
        const madeBy = defined(station.manufacturer);
        const meterBy = defined(station.energyMeterModels.get(asText(meter['@id'])));
        const model = defined(madeBy.model);
        const meterModel = defined(meterBy.model);
        expect(
            `${asText(station.chargingStation['@id'])}: ${asText((madeBy.manufacturer['name'] as JSONObject)['en'])} ${asText(model['@id'])}`,
        ).toBe('DE*GEF*S1: GraphDefined Charging Stations GD-DC300');
        expect(
            `${asText(meter['@id'])}: ${asText((meterBy.manufacturer['name'] as JSONObject)['en'])} ${asText(meterModel['@id'])}, serial ${asText(meter['serialNumber'])}, ${(meter['signatureMethods'] as string[]).join(', ')}, key ${asText(defined((meter['publicKeys'] as JSONObject[])[0])['@id']).slice(0, 8)}`,
        ).toBe('DE*GEF*M1*1: Kernberg DC Metering KDM-500, serial DCM-2026-001-1, OCMF, key 06f65dba');
        expect(
            `${asText(model['maxPower'])} W, hardware ${(model['hardwareRevisions'] as string[]).join('/')}, firmware ${(model['firmwareVersions'] as string[]).join('/')}; class ${asText(meterModel['accuracyClass'])}`,
        ).toBe('300000 W, hardware 1.0/1.1, firmware 2.4.0/2.5.0; class B');
        expect(station.warnings).toEqual([]);

        const tariff = defined(station.tariffs.get('DE*GEF*E1*1')?.[0]);
        const priceOf = (elements: JSONValue | undefined): string =>
            asText(defined((defined((elements as JSONObject[])[0])['priceComponents'] as JSONObject[])[0])['price']);
        expect(
            `${asText(tariff['@id'])} ${priceOf(tariff['elements'])} €/kWh, by the price statement ${priceOf(defined(price.statement.prices[0])['elements'])} €/kWh`,
        ).toBe('DE*GEF*T_DC 0.69 €/kWh, by the price statement 0.65 €/kWh');
    });

    it('needs the checkpoints months later: the attestations alone have ended', () => {
        const monthsLater = toTimestamp(started + 90 * 24 * 60 * 60 * 1000);
        expect(monthsLater).toBe('2027-03-20T20:11:50.534Z');

        expect(() => ChargingStationProof.parse(evidence.chargingStationProof).verify(anchor, monthsLater)).toThrow(
            'Valid attestations of trusted keys of 0 holders attest the root effectiveTree:sha256:hex:76806dfc33fdaf521366ebe10c570ac0e9243d0d03734fcd1f40aca6dc3f44f7 of the proof, not of 2!',
        );

        // The commit proof in the witnessed checkpoint 4 still proves the version of the station proof.
        const proof = ChargingStationProof.parse(evidence.chargingStationProof);
        proof.verifyAgainstCommitProof(CheckpointProof.parse(evidence.commitProof));
    });

    it('refuses another price, another time, another station and a checkpoint without witnesses, as C# does', () => {
        // a) A statement of another price: its signature is not the one of its content.
        const otherPrice = clone(defined(evidence.priceStatements[0]) as JSONObject);
        const element = defined(
            (defined(((otherPrice['priceStatus'] as JSONObject)['prices'] as JSONObject[])[0])['elements'] as JSONObject[])[0],
        );
        defined((element['priceComponents'] as JSONObject[])[0])['price'] = Decimal.parse('0.09');
        expect(() => verifyEvidence({ ...evidence, priceStatements: [otherPrice] }, { witnesses, requiredWitnesses: 2 })).toThrow(
            'The signature of the price statement is invalid: The signature is invalid!',
        );

        // b) A session claimed to have begun an hour earlier, before the statement was valid.
        const station = verifyChargingStation(anchor, evidence.chargingStationProof, { at: started, evseId: 'DE*GEF*E1*1' });
        expect(verifyPriceStatements(station, [...evidence.priceStatements], { at: started - 60 * 60 * 1000 }).size).toBe(0);
        expect(() =>
            PriceStatement.parse(evidence.priceStatements[0]).verify('QA', 'DE*GEF', station.operatorSigningKeys),
        ).not.toThrow();

        // c) A station proof of 300 kW: it leads to another root than the commit.
        const other = clone(evidence.chargingStationProof as JSONObject);
        defined(evseOf(other))['maxPower'] = 300000;
        expect(() =>
            ChargingStationProof.parse(other).verifyAgainstCommitProof(CheckpointProof.parse(evidence.commitProof)),
        ).toThrow(
            'The proof leads to effectiveTree:sha256:hex:d31f5835b71bbee6f7d751b514574bc218669b836bc425a61710930c121a8197, not to effectiveTree:sha256:hex:76806dfc33fdaf521366ebe10c570ac0e9243d0d03734fcd1f40aca6dc3f44f7!',
        );

        // e) Checkpoint 5 as it was before its witnesses signed it.
        const unwitnessed = clone((json['checkpoints'] as JSONArray)[1] as JSONObject);
        unwitnessed['signatures'] = (unwitnessed['signatures'] as JSONObject[]).filter(
            signature => signature['role'] !== 'witness',
        );
        expect(() =>
            verifyEvidence(
                { ...evidence, checkpoints: [defined((json['checkpoints'] as JSONArray)[0]), unwitnessed] },
                { witnesses, requiredWitnesses: 2 },
            ),
        ).toThrow(/signed by 0 of the trusted witnesses/);
    });
});

describe('The price status of a price statement (SPECIFICATION.md 2, 12.1)', () => {
    /** The price statement of A10, its price status, or its prices of DE*GEF*T_DC, changed. */
    const statement = (change: (priceStatus: JSONObject, prices: JSONObject) => void): JSONObject => {
        const given = clone(defined(evidence.priceStatements[0]) as JSONObject);
        const priceStatus = given['priceStatus'] as JSONObject;
        change(priceStatus, defined((priceStatus['prices'] as JSONObject[])[0]));
        return given;
    };

    const invalid = (error: string): string => `Invalid price status of the price statement: ${error}`;

    it('names each charging tariff by its identification, {operatorId}*T{suffix}, as WWCP_POI3 reads it', () => {
        expect(PriceStatement.parse(statement(() => undefined)).prices.length).toBe(1);

        // A tariff of the pattern the EVSE does not name is read, and refused where its references are checked.
        expect(() =>
            PriceStatement.parse(
                statement((_, prices) => {
                    prices['chargingTariffId'] = 'DE*GEF*T2';
                }),
            ),
        ).not.toThrow();

        for (const chargingTariffId of ['DE*GEF*AC', 'DE*POI*FOREIGN', 'T_DC', 5])
            expect(() =>
                PriceStatement.parse(
                    statement((_, prices) => {
                        prices['chargingTariffId'] = chargingTariffId;
                    }),
                ),
            ).toThrow(invalid("The prices of a charging tariff need a valid 'chargingTariffId'!"));
    });

    it('is refused as WWCP_POI3 refuses it, in its words and order', () => {
        const refusal = (change: (priceStatus: JSONObject, prices: JSONObject) => void): string => {
            try {
                PriceStatement.parse(statement(change));
            } catch (e) {
                return e instanceof Error ? e.message : String(e);
            }
            return 'taken';
        };

        expect(
            refusal(priceStatus => {
                priceStatus['prices'] = {};
            }),
        ).toBe(invalid('A price status must be a JSON object { prices: [ { chargingTariffId, elements }, … ] }!'));
        expect(
            refusal(priceStatus => {
                priceStatus['x'] = 1;
            }),
        ).toBe(invalid("Unknown property 'x' of a price status!"));
        expect(
            refusal(priceStatus => {
                priceStatus['@context'] = 'x';
            }),
        ).toBe(
            invalid(
                "The JSON-LD context of a price status must be 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/chargingPrices/v1'!",
            ),
        );
        expect(
            refusal(priceStatus => {
                priceStatus['prices'] = [5];
            }),
        ).toBe(invalid('The prices of a charging tariff must be a JSON object { chargingTariffId, elements }!'));
        expect(
            refusal((_, prices) => {
                prices['x'] = 1;
            }),
        ).toBe(invalid("Unknown property 'x' of the prices of a charging tariff!"));
        expect(
            refusal((_, prices) => {
                prices['@context'] = 'x';
            }),
        ).toBe(
            invalid(
                "The JSON-LD context of the prices of a charging tariff must be 'https://open.charging.cloud/contexts/wwcp/roamingNetwork/chargingTariffPrices/v1'!",
            ),
        );
        expect(
            refusal((_, prices) => {
                prices['elements'] = [];
            }),
        ).toBe(invalid("The prices of the charging tariff 'DE*GEF*T_DC' need their elements as a JSON array, at least one!"));
        expect(
            refusal((_, prices) => {
                prices['elements'] = [5];
            }),
        ).toBe(invalid('A charging tariff element must be a JSON object!'));
        expect(
            refusal((_, prices) => {
                prices['elements'] = [{ priceComponents: [] }];
            }),
        ).toBe(invalid('A charging tariff element needs at least one price component!'));
        expect(
            refusal(priceStatus => {
                priceStatus['prices'] = [...(priceStatus['prices'] as JSONObject[]), ...(priceStatus['prices'] as JSONObject[])];
            }),
        ).toBe(invalid("A price status must name the charging tariff 'DE*GEF*T_DC' only once!"));

        // What WWCP_POI3 throws reading it, as its TryParse gives it: bare.
        expect(
            refusal((_, prices) => {
                prices['elements'] = [{ priceComponents: [{ type: 'ENERGY', price: [] }] }];
            }),
        ).toBe('Cannot cast Newtonsoft.Json.Linq.JArray to Newtonsoft.Json.Linq.JToken.');

        expect(() => PriceStatement.parse({ ...statement(() => undefined), priceStatus: [] })).toThrow(
            'A price statement needs its price status!',
        );
    });

    it('holds its elements as a version holds those of a charging tariff, else refused before its signature (D18)', () => {
        const elementOf = (prices: JSONObject): JSONObject => defined((prices['elements'] as JSONObject[])[0]);

        const refusal = (change: (element: JSONObject) => void): string => {
            try {
                PriceStatement.parse(
                    statement((_, prices) => {
                        change(elementOf(prices));
                    }),
                );
            } catch (e) {
                return e instanceof Error ? e.message : String(e);
            }
            return 'taken';
        };

        const notHeld = (path: string, reason: string): string =>
            invalid(
                `'${path}' of the prices of the charging tariff 'DE*GEF*T_DC' is not written as a charging tariff holds it: ${reason}!`,
            );

        // A restriction this reader does not know would else be priced where its signer did not price it.
        expect(
            refusal(element => {
                element['restrictions'] = { startTime: '08:00', maxStateOfCharge: 80 };
            }),
        ).toBe(notHeld('elements[0].restrictions.maxStateOfCharge', 'the content leaves it out'));
        expect(
            refusal(element => {
                element['x'] = 1;
            }),
        ).toBe(notHeld('elements[0].x', 'the content leaves it out'));
        expect(
            refusal(element => {
                element['restrictions'] = { minPower: '11' };
            }),
        ).toBe(notHeld('elements[0].restrictions.minPower', "the content holds it as '11'"));
        expect(
            refusal(element => {
                element['restrictions'] = { daysOfWeek: ['TUESDAY', 'MONDAY'] };
            }),
        ).toBe(notHeld('elements[0].restrictions.daysOfWeek', 'its elements are in the order the content holds them in'));

        // Restrictions it knows, as a version holds them, are taken; the signature is what is checked then.
        expect(
            refusal(element => {
                element['restrictions'] = { startTime: '08:00', endTime: '18:00', daysOfWeek: ['MONDAY', 'TUESDAY'] };
            }),
        ).toBe('taken');

        // A price as given, also with trailing zeros, as a decimal holds it.
        expect(
            refusal(element => {
                defined((element['priceComponents'] as JSONObject[])[0])['price'] = Decimal.parse('0.390');
            }),
        ).toBe('taken');
    });
});

describe('ECDSA twins of price statements', () => {
    it('finds the twin (r, n − s) of a statement valid and of the same digest: the same statement', () => {
        const statements = readJSON('published/QA-checkpoint-4-priceStatements.json') as JSONArray;
        const original = PriceStatement.parse(statements[0]);
        const twin = PriceStatement.parse(readJSON('proofs/QA-priceStatement-malleated-twin.json'));
        const snapshot4 = readJSON('published/QA-checkpoint-4-snapshot.json') as JSONObject;
        const keys = POIPublicKey.parseAll(
            defined(RoamingNetwork.parse(snapshot4['roamingNetwork']).chargingStationOperator('DE*GEF'))['signingKeys'],
            'keys',
        );

        original.verify('QA', 'DE*GEF', keys);
        twin.verify('QA', 'DE*GEF', keys);

        // The digest leaves the signature value out (12.1).
        expect(twin.value).not.toBe(original.value);
        expect(twin.digestHex()).toBe(original.digestHex());
        expect(priceStatementsRoot([original, twin])).toEqual(priceStatementsRoot([original]));

        // Given both, the app takes them as one statement, not as two of one sequence, a split view.
        const station = verifyChargingStation(anchor, evidence.chargingStationProof, { at: started });
        const prices = verifyPriceStatements(
            station,
            [defined(statements[0]), readJSON('proofs/QA-priceStatement-malleated-twin.json')],
            { at: get(original.json, 'signedAt') as string },
        );
        expect(defined(prices.get('EVSE:DE*GEF*E1*1')).statement.sequence).toBe(0);
    });
});

it('checks every predecessor condition between the price after-link and the including checkpoint', () => {
    const verified = verifyEvidence(evidence, { witnesses, requiredWitnesses: 2 });
    const first = defined(verified.checkpoints[0]).checkpoint;
    const last = defined(verified.checkpoints[1]).checkpoint;
    expect(() => {
        verifyCheckpointLine([first, last]);
    }).not.toThrow();
    // Isolate the ordering predicate after authentication. These variants have no signature claim.
    for (const [field, value] of [
        ['epoch', 'different'],
        ['roamingNetworkId', 'foreign'],
        ['previousId', last.id],
        ['sequence', first.sequence + 2],
        ['revision', first.revision],
        ['revision', first.revision - 1],
    ] as const) {
        const changed = Object.create(last, { [field]: { value } }) as Checkpoint;
        expect(
            check(() => {
                verifyCheckpointLine([first, changed]);
            }),
        ).toMatchObject({ ok: false, reasonCode: 'CHECKPOINT_LINE_INVALID' });
    }
});
