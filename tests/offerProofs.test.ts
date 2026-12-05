import { describe, expect, it } from 'vitest';

import { AT, defined, readJSON }       from './helpers.ts';
import { anchorPQ }                    from './qa.ts';

import { KeyStatement }                from '../src/proofs/keyStatement.ts';
import { TrustContext }                from '../src/proofs/trustContext.ts';
import { verifyChargingTariffOffers }  from '../src/verifier/offers.ts';
import { get, isObject, type JSONObject } from '../src/json/value.ts';


describe('verifyChargingTariffOffers', () => {

    it('verifies a proof with no offers against both a trust anchor and a trust context', () => {

        const proof    = readJSON('proofs/QA-proof-station-DE_GEF_S1.json') as JSONObject;
        const rn       = defined(isObject(get(proof, 'roamingNetwork')) ? get(proof, 'roamingNetwork') as JSONObject : undefined);
        const rno      = defined(isObject(get(rn, 'operator')) ? get(rn, 'operator') as JSONObject : undefined);
        const ks       = KeyStatement.parse(get(rno, 'keyStatement'));
        const context  = TrustContext.create(anchorPQ, ks, { trustedIdentityKeyIds: anchorPQ.holders.flat(), at: AT });

        const byAnchor  = verifyChargingTariffOffers(anchorPQ, proof, { evseId: 'DE*GEF*E1*1', at: AT });
        const byContext = verifyChargingTariffOffers(context,  proof, { evseId: 'DE*GEF*E1*1' });

        expect(byAnchor.evseId).toBe('DE*GEF*E1*1');
        expect(byAnchor.chargingStationId).toBe('DE*GEF*S1');
        expect(byAnchor.chargingPoolId).toBe('DE*GEF*P1');
        expect(byAnchor.operatorCoveringOffers).toEqual([]);
        expect(byAnchor.applicableOffers).toEqual([]);
        expect(byAnchor.exhaustionStatus).toBe('not-proven');
        expect(byAnchor.sessionEligibility).toBe('not-proven');
        expect(byContext.evseId).toBe('DE*GEF*E1*1');

        // Also proves absence when eMobilityProviders is absent in QA (0 providers in QA).
        const withAbsentProvider = verifyChargingTariffOffers(anchorPQ, proof, { evseId: 'DE*GEF*E1*1', eMobilityProviderId: 'DE-GDF', at: AT });
        expect(withAbsentProvider.provider).toBeUndefined();
        expect(withAbsentProvider.providerCoveringOffers).toEqual([]);

    });

    it('refuses invalid EVSE or provider identifications before verifying', () => {

        const proof = readJSON('proofs/QA-proof-station-DE_GEF_S1.json') as JSONObject;

        expect(() => verifyChargingTariffOffers(anchorPQ, proof, { evseId: 'not-an-evse', at: AT }))
            .toThrow("Invalid EVSE identification 'not-an-evse'!");

        expect(() => verifyChargingTariffOffers(anchorPQ, proof, { evseId: 'DE*GEF*E1*1', eMobilityProviderId: 'bad-id', at: AT }))
            .toThrow("Invalid e-mobility provider identification 'bad-id'!");

    });

});
