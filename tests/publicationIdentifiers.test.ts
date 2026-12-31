import { readFileSync } from 'node:fs';

import { describe, expect, it } from 'vitest';

import { lifecycle } from './conformance.ts';
import { defined } from './helpers.ts';

import { isPublicationId } from '../src/common.ts';
import {
    CUSTOMER_CONSENT_CONTEXT,
    CheckpointEvidenceRecord,
    CustomerConsent,
    EpochRecovery,
    TrustListCuratorAnchor,
    parseWitnessPublicationPolicy,
    type JSONObject,
} from '../src/index.ts';
import { parseJSONObject } from '../src/json/parse.ts';

describe('The identifiers of publications (SPECIFICATION.md 13.4 and 14.6, An_identifier_of_a_publication_has_no_control_characters_and_no_white_space_around_it of WWCP_POI3)', () => {
    /** Control characters of both blocks anywhere, white space and U+FEFF at the edges. */
    const REFUSED = [
        '',
        ...['\u0000', '\u0009', '\u001F', '\u007F', '\u0080', '\u0085', '\u009F'].flatMap(control => [
            `NAP${control}DE`,
            `${control}NAP`,
            `NAP${control}`,
        ]),
        ...[' ', '\u00A0', '\u1680', '\u2000', '\u200A', '\u2028', '\u2029', '\u202F', '\u205F', '\u3000', '\uFEFF'].flatMap(
            space => [`${space}NAP`, `NAP${space}`],
        ),
    ];
    const TAKEN = ['NAP DE', 'NAP\u00A0DE', 'NAP\uFEFFDE', '\u200BNAP\u200B', 'Zugangspunkt für Ladesäulen', '~', '\u00A1'];

    it('refuses control characters anywhere and white space at the edges, and trims nothing', () => {
        for (const text of REFUSED) expect(isPublicationId(text), JSON.stringify(text)).toBe(false);
        for (const text of TAKEN) expect(isPublicationId(text), JSON.stringify(text)).toBe(true);
        expect(isPublicationId(undefined)).toBe(false);
    });

    it('counts UTF-16 code units, up to the greatest length and not beyond', () => {
        expect(isPublicationId('a'.repeat(512))).toBe(true);
        expect(isPublicationId('a'.repeat(513))).toBe(false);
        expect(isPublicationId('\u{1F50C}'.repeat(256))).toBe(true);
        expect(isPublicationId('\u{1F50C}'.repeat(256) + 'a')).toBe(false);
        expect(isPublicationId('a'.repeat(128), 128)).toBe(true);
        expect(isPublicationId('a'.repeat(129), 128)).toBe(false);
    });

    it('is what every document naming one is read with', () => {
        const recovery = parseJSONObject(defined(lifecycle.epochRecoveries[0]).recovery);
        const record = parseJSONObject(defined(lifecycle.evidenceRecords[0]).record);
        const policy = (
            parseJSONObject(readFileSync(new URL('./vectors/price-publication.json', import.meta.url), 'utf8')) as {
                policy: JSONObject;
            }
        ).policy;
        const witnesses = policy['witnesses'] as JSONObject[];

        const read: Record<string, readonly [refusal: string, (id: string) => unknown]> = {
            curator: ['Invalid curator issuerId!', (id): unknown => TrustListCuratorAnchor.create(id, [['a'.repeat(64)]], 1)],
            recovery: [
                'Epoch recovery reason must be a non-empty trimmed string!',
                (id): unknown => EpochRecovery.parse({ ...recovery, reason: id }),
            ],
            record: [
                'Invalid roamingNetworkId in checkpoint evidence record!',
                (id): unknown => CheckpointEvidenceRecord.parse({ ...record, roamingNetworkId: id }),
            ],
            witness: [
                'Invalid publication identity',
                (id): unknown =>
                    parseWitnessPublicationPolicy({
                        ...policy,
                        witnesses: [{ ...defined(witnesses[0]), id }, ...witnesses.slice(1)],
                    }),
            ],
            consent: [
                'Invalid customer consent identity',
                (id): unknown =>
                    CustomerConsent.parse({
                        '@context': CUSTOMER_CONSENT_CONTEXT,
                        roamingNetworkId: 'rn1',
                        EVSEId: id,
                        algorithm: 'Ed25519',
                    }),
            ],
        };

        for (const [document, [refusal, parse]] of Object.entries(read)) {
            const said = (id: string): string => {
                try {
                    parse(id);
                    return '';
                } catch (e) {
                    return e instanceof Error ? e.message : String(e);
                }
            };

            for (const id of ['NAP\u007FDE', 'NAP\u009F', '\u0085NAP', '\uFEFFNAP', 'NAP\u00A0'])
                expect(said(id), `${document} ${JSON.stringify(id)}`).toBe(refusal);

            // Whatever else is said of the document, it is not said of the identifier.
            for (const id of ['NAP DE', 'NAP\uFEFFDE']) expect(said(id), `${document} ${JSON.stringify(id)}`).not.toBe(refusal);
        }
    });
});
