import { describe, expect, it } from 'vitest';

import { readJSON } from './helpers.ts';

import { applyChangeSet } from '../src/history/apply.ts';
import { ChangeSet, CHANGE_SET_CONTEXT, changeSetIdentification } from '../src/history/changeSet.ts';
import { etagToJSON } from '../src/etags.ts';
import { RoamingNetwork } from '../src/network/roamingNetwork.ts';
import { clone, get, without, type JSONObject, type JSONValue } from '../src/json/value.ts';

// The URLs of the copies of a roaming network, `urls` (SPECIFICATION.md section 2), and the quorum of its operator, which
// fits its keys in every version, not between the changes of one change set (4.1, "Holders joining and leaving"): as
// WWCP_POI3 at c94c762 reads and changes them, in its words. Every verdict below is the one WWCP_POI3 gave for the same
// version (`RoamingNetwork.TryParse`) or the same change set (`TryApplyPendingChangeSet`) of the revisions 0 to 2 of QA,
// the after ETags those WWCP_POI3 at 9634070 calculated for the same change sets of the run of that time
// (`TryApplyPendingChangeSet`).

const AT = '2026-11-16T20:40:00.000Z';
const REVISION = [0, 1, 2].map(revision => RoamingNetwork.parse(readJSON(`published/QA-revision${revision}.json`)));
const QA = REVISION[2] as RoamingNetwork;
const ALPHA = 'https://alpha.example/RNs/QA';
const NETWORK = "the roaming network 'QA'";

/** Why QA at revision 2, without its eTags and changed as given, is refused as a version, word for word; 'taken' otherwise. */
function version(change: (network: JSONObject, operator: JSONObject) => void, revision = 2): string {
    const json = without(clone(readJSON(`published/QA-revision${revision}.json`) as JSONObject), 'eTags');
    change(json, json['operator'] as JSONObject);
    try {
        RoamingNetwork.parse(json);
    } catch (e) {
        return e instanceof Error ? e.message : String(e);
    }
    return 'taken';
}

const withURLs = (urls: JSONValue): string =>
    version(network => {
        network['urls'] = urls;
    });

/** A change set of the given changes at AT, unsigned, leading to the version of the given json and cbor ETags, else to the one before. */
function changeSetOf(before: RoamingNetwork, changes: JSONObject[], after?: readonly [string, string]): ChangeSet {
    const beforeETags = before.changeSetETags().map(eTag => etagToJSON(eTag));
    const json: JSONObject = {
        '@context': CHANGE_SET_CONTEXT,
        roamingNetworkId: before.id,
        createdAt: AT,
        changes,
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

/** Why the given changes are refused, word for word; 'taken' when they lead to the version of the given ETags WWCP_POI3 calculated. */
function outcome(changes: JSONObject[], after?: readonly [string, string], before = QA): string {
    try {
        applyChangeSet(before, changeSetOf(before, changes, after), { checkOwnership: false });
    } catch (e) {
        return e instanceof Error ? e.message : String(e);
    }
    return 'taken';
}

const property =
    (entityType: string, entityId: string) =>
    (propertyName: string, newValue?: JSONValue): JSONObject =>
        newValue === undefined
            ? { kind: 'RemoveProperty', entityType, entityId, propertyName }
            : { kind: 'UpdateProperty', entityType, entityId, propertyName, newValue };

const network = property('RoamingNetwork', 'QA');
const operator = property('RoamingNetworkOperator', 'OCC');
const element = (kind: string, elementId: string, more: JSONObject = {}): JSONObject => ({
    kind,
    entityType: 'RoamingNetwork',
    entityId: 'QA',
    elementPath: [{ propertyName: 'urls', elementId }],
    ...more,
});

/** The keys of the operator of the given revision, given to another one: its identity keys, the certificates of its signing keys, its key statement. */
const keysOf = (revision: number): JSONObject[] => {
    const from = get((REVISION[revision] as RoamingNetwork).content, 'operator') as JSONObject;
    return ['identityKeys', 'signingKeyCertificates', 'keyStatement'].map(name => operator(name, from[name]));
};

const NOT_A_NETWORK = 'is not the one of a roaming network, ~/RNs/{RN_Id}, without a query, a fragment or a trailing slash!';

describe('The URLs of the copies of a roaming network (2)', () => {
    it('are read with the roaming network, in their order, none when it names none', () => {
        expect((REVISION[0] as RoamingNetwork).urls).toEqual([ALPHA]);
        expect((REVISION[1] as RoamingNetwork).urls).toEqual([ALPHA, 'https://beta.example/RNs/QA']);
        expect(QA.urls).toEqual([ALPHA, 'https://beta.example/RNs/QA', 'https://gamma.example/RNs/QA']);

        expect(version(() => undefined)).toBe('taken');
        expect(
            version(json => {
                delete json['urls'];
            }),
        ).toBe('taken');
        expect(
            RoamingNetwork.parse(without(without(clone(readJSON('published/QA-revision2.json') as JSONObject), 'eTags'), 'urls'))
                .urls,
        ).toEqual([]);

        // Their order is content: another order is another version.
        expect(withURLs([...QA.urls].reverse())).toBe('taken');
        expect(
            version(json => {
                json['urls'] = [...QA.urls].reverse();
                json['eTags'] = (readJSON('published/QA-revision2.json') as JSONObject)['eTags'] as JSONValue;
            }),
        ).toBe("The ETags of the roaming network 'QA' do not match its content: the json ETag (sha256) differs!");

        // In another case of its scheme, under a path, at a port, at an IPv6 address.
        for (const url of [
            'HTTPS://alpha.example/RNs/QA',
            'https://alpha.example/api/v1/RNs/QA',
            'https://alpha.example:8443/RNs/QA',
            'https://[::1]/RNs/QA',
            'https://alpha.example/RNs/%51A',
        ])
            expect(withURLs([url]), url).toBe('taken');

        expect(withURLs(Array.from({ length: 16 }, (_, index) => `https://h${index}.example/RNs/QA`))).toBe('taken');
    });

    it('are refused as WWCP_POI3 refuses them, in its words and its order', () => {
        for (const [urls, refusal] of [
            [null, `The 'urls' of ${NETWORK} must be a JSON array of URLs!`],
            [{ a: 1 }, `The 'urls' of ${NETWORK} must be a JSON array of URLs!`],
            [ALPHA, `The 'urls' of ${NETWORK} must be a JSON array of URLs!`],
            [[], `The 'urls' of ${NETWORK} must name at least one URL, or be left out!`],
            [
                Array.from({ length: 17 }, (_, index) => `https://h${index}.example/RNs/QA`),
                `The 'urls' of ${NETWORK} must name at most 16 URLs, not 17!`,
            ],
            [[1], `The 'urls' of ${NETWORK} must name absolute URLs, not '1'!`],
            [[null], `The 'urls' of ${NETWORK} must name absolute URLs, not ''!`],
            [['   '], `The 'urls' of ${NETWORK} must name absolute URLs, not '   '!`],
            [
                ['https://alpha_example/RNs/QA'],
                `The 'urls' of ${NETWORK} must name absolute URLs, not 'https://alpha_example/RNs/QA'!`,
            ],
            [
                ['https://alpha.example:99999/RNs/QA'],
                `The 'urls' of ${NETWORK} must name absolute URLs, not 'https://alpha.example:99999/RNs/QA'!`,
            ],
            [[ALPHA, ALPHA], `The 'urls' of ${NETWORK} must not name a URL twice!`],
            [[ALPHA, `${ALPHA} `], `The 'urls' of ${NETWORK} must not name a URL twice!`],
            [
                [`https://${'a'.repeat(40)}.example/${'p'.repeat(449)}/RNs/QA`],
                `A URL of ${NETWORK} has 513 characters, more than 512!`,
            ],
            [['http://alpha.example/RNs/QA'], `The URL 'http://alpha.example/RNs/QA' of ${NETWORK} is no https URL!`],
            [
                ['https://user@alpha.example/RNs/QA'],
                `The URL 'https://user@alpha.example/RNs/QA' of ${NETWORK} must not name user information!`,
            ],
            [
                ['https://alpha.example?x@y/RNs/QA'],
                `The URL 'https://alpha.example?x@y/RNs/QA' of ${NETWORK} must not name user information!`,
            ],
            [['https://alpha.example/RNs/QA?x=1'], `The URL 'https://alpha.example/RNs/QA?x=1' of ${NETWORK} ${NOT_A_NETWORK}`],
            [['https://alpha.example/RNs/QA#'], `The URL 'https://alpha.example/RNs/QA#' of ${NETWORK} ${NOT_A_NETWORK}`],
            [['https://alpha.example/RNs/QA/'], `The URL 'https://alpha.example/RNs/QA/' of ${NETWORK} ${NOT_A_NETWORK}`],
            [['https://alpha.example'], `The URL 'https://alpha.example' of ${NETWORK} ${NOT_A_NETWORK}`],
            [['https://alpha.example/rns/QA'], `The URL 'https://alpha.example/rns/QA' of ${NETWORK} ${NOT_A_NETWORK}`],
            [
                ['https://alpha.example/RNs/%20'],
                `The URL 'https://alpha.example/RNs/%20' of ${NETWORK} is one of the roaming network ' '!`,
            ],
            [['https://alpha.example/RNs//'], `The URL 'https://alpha.example/RNs//' of ${NETWORK} ${NOT_A_NETWORK}`],
            [
                ['https://alpha.example/RNs/Other'],
                `The URL 'https://alpha.example/RNs/Other' of ${NETWORK} is one of the roaming network 'Other'!`,
            ],
            [['https://alpha.example/RNs/Q%ZZ'], `The URL 'https://alpha.example/RNs/Q%ZZ' of ${NETWORK} ${NOT_A_NETWORK}`],
            // As written, not without case.
            [
                ['https://alpha.example/RNs/qa'],
                `The URL 'https://alpha.example/RNs/qa' of ${NETWORK} is one of the roaming network 'qa'!`,
            ],
            // What its trust anchor would not take (8.6), before its path.
            ...[':0', ':', ':08443'].map(
                port =>
                    [
                        [`https://alpha.example${port}/RNs/other`],
                        `The URL 'https://alpha.example${port}/RNs/other' of ${NETWORK} must name a valid host and, if any, a port from 1 to 65535!`,
                    ] as const,
            ),
            [
                ['https://[fe80::1%25eth0]/RNs/QA'],
                `The URL 'https://[fe80::1%25eth0]/RNs/QA' of ${NETWORK} must name a valid host and, if any, a port from 1 to 65535!`,
            ],
            ...['256.1.1.1', '192.0.2.01', 'alpha.1', 'alpha.0x', '[::ffff:192.0.2.01]'].map(
                host =>
                    [
                        [`https://${host}/RNs/QA`],
                        `The URL 'https://${host}/RNs/QA' of ${NETWORK} must name a valid host and, if any, a port from 1 to 65535!`,
                    ] as const,
            ),
            ...['a b', 'a\\b', 'a\u0085b'].map(
                text =>
                    [
                        [`https://alpha.example/${text}/RNs/other`],
                        `The URL 'https://alpha.example/${text}/RNs/other' of ${NETWORK} must not contain white space, control characters or a backslash!`,
                    ] as const,
            ),
        ] as const)
            expect(withURLs(urls as JSONValue), JSON.stringify(urls).slice(0, 60)).toBe(refusal);

        // As Hermod reads a URL, which the content holds as Hermod writes it: trimmed, with its scheme.
        expect(withURLs(['alpha.example/RNs/QA'])).toBe(
            `'urls[0]' is not written as the content holds it: the content holds it as '"${ALPHA}"'!`,
        );
        expect(withURLs([` ${ALPHA} `])).toBe(
            "'urls' is not written as the content holds it: the texts of its elements are trimmed!",
        );

        // After what it reads of itself and its tree hash algorithms, before its operator.
        expect(
            version(json => {
                json['urls'] = ['http://alpha.example/RNs/QA'];
                json['name'] = 'x';
            }),
        ).toBe("JSON property 'name' is not an object!");
        expect(
            version(json => {
                json['urls'] = ['http://alpha.example/RNs/QA'];
                json['treeHashAlgorithms'] = ['md5'];
            }),
        ).toBe("Unknown tree hash algorithm 'md5': sha256, sha384 or sha512!");
        expect(
            version((json, occ) => {
                json['urls'] = ['http://alpha.example/RNs/QA'];
                occ['minConsensus'] = 9;
            }),
        ).toBe(`The URL 'http://alpha.example/RNs/QA' of ${NETWORK} is no https URL!`);
    });

    it('are changed as a whole, by the roaming network operator, as WWCP_POI3 applies it', () => {
        expect(
            outcome(
                [network('urls', [ALPHA])],
                [
                    'c66d9f97b85d5680fed140f8c2a0ac767f65c4eb1f2bb4fa25b148dfab86a798',
                    '390bb9dc30db8b0a1bc5cec8cf2523877962312c3c9ce3729e6b340b90e60614',
                ],
            ),
        ).toBe('taken');
        expect(
            outcome(
                [{ ...network('urls', [ALPHA]), oldValue: [...QA.urls] }],
                [
                    'c66d9f97b85d5680fed140f8c2a0ac767f65c4eb1f2bb4fa25b148dfab86a798',
                    '390bb9dc30db8b0a1bc5cec8cf2523877962312c3c9ce3729e6b340b90e60614',
                ],
            ),
        ).toBe('taken');
        expect(
            outcome(
                [network('urls', ['https://gamma.example/RNs/QA', ALPHA])],
                [
                    '8cfab3df6c8bd4b01ba395ef3e28f84631b5d98ed39e16f71ff9dc74762d8e4e',
                    '9b22a4d0f0473fa3deeba9063b186d5d7c471f4096a26f5d04952b004a382ea4',
                ],
            ),
        ).toBe('taken');
        expect(
            outcome(
                [network('urls')],
                [
                    '02e8e3fa61fe09c69cfe5ec1c557738243aeace6ec0a25246cf9eab88e11aefb',
                    '10e8f172358d3f1acd849fe56ad867338c593e0291a0579da409a5257c6c5d5b',
                ],
            ),
        ).toBe('taken');

        // Owned by the roaming network operator: its signing keys, two of its three holders.
        expect(() => applyChangeSet(QA, changeSetOf(QA, [network('urls', [ALPHA])]))).toThrow(
            "Change 0: UpdateProperty of the RoamingNetwork 'QA' ('urls') needs signatures by signing keys of 2 holders of the roaming network operator 'OCC'!",
        );

        expect(outcome([network('urls'), network('urls')])).toBe("Change 1: the property 'urls' does not exist!");
        expect(outcome([{ ...network('urls', [ALPHA]), oldValue: [ALPHA] }])).toBe(
            `Change 0: the property 'urls' is no longer the expected old value, but '${JSON.stringify(QA.urls)}'!`,
        );

        for (const change of [
            element('AddElement', 'https://delta.example/RNs/QA', { newValue: 'https://delta.example/RNs/QA' }),
            element('RemoveElement', ALPHA),
        ])
            expect(outcome([change])).toBe(`Change 0: the urls of ${NETWORK} are changed as a whole, not element by element!`);

        // Refused as they are read, in the words of the change.
        expect(outcome([network('urls', [])])).toBe(
            `Change 0: The 'urls' of ${NETWORK} must name at least one URL, or be left out!`,
        );
        expect(outcome([network('urls', ALPHA)])).toBe(`Change 0: The 'urls' of ${NETWORK} must be a JSON array of URLs!`);
        expect(outcome([network('urls', ['http://alpha.example/RNs/QA'])])).toBe(
            `Change 0: The URL 'http://alpha.example/RNs/QA' of ${NETWORK} is no https URL!`,
        );
        expect(outcome([network('urls', ['https://alpha.example/RNs/Other'])])).toBe(
            `Change 0: The URL 'https://alpha.example/RNs/Other' of ${NETWORK} is one of the roaming network 'Other'!`,
        );
        expect(outcome([network('urls', [ALPHA, ALPHA])])).toBe(`Change 0: The 'urls' of ${NETWORK} must not name a URL twice!`);

        // What is signed is what is held: given as Hermod writes them.
        for (const url of ['alpha.example/RNs/QA', ` ${ALPHA} `])
            expect(outcome([network('urls', [url])])).toBe(
                `Change 0: the property 'urls' of ${NETWORK} is not given as the content holds it, '["${ALPHA}"]'!`,
            );
    });
});

describe('The quorum of a roaming network operator, of every version (4.1, Holders joining and leaving)', () => {
    it('is refused of a version whose keys it does not fit, as the operator is read', () => {
        const invalid = 'The given JSON representation of a roaming network operator is invalid: ';

        expect(
            version((_, occ) => {
                occ['minConsensus'] = 9;
            }),
        ).toBe(
            `${invalid}The minConsensus 9 of the roaming network operator 'OCC' needs signing keys of as many holders, not of 3!`,
        );
        expect(
            version((_, occ) => {
                delete occ['minConsensus'];
            }),
        ).toBe(
            `${invalid}The minConsensus 1 of the roaming network operator 'OCC' must be more than half of the 3 holders of its signing keys!`,
        );
        expect(
            version((_, occ) => {
                occ['minConsensus'] = 2;
            }, 0),
        ).toBe(
            `${invalid}The minConsensus 2 of the roaming network operator 'OCC' needs signing keys of as many holders, not of 1!`,
        );
        expect(
            version((_, occ) => {
                occ['minConsensus'] = 0;
            }, 0),
        ).toBe('The minConsensus of a roaming network operator must be a whole number from 1 to 255!');

        // A quorum of one is written as none.
        expect(
            version((_, occ) => {
                occ['minConsensus'] = 1;
            }, 0),
        ).toBe("'operator.minConsensus' is not written as the content holds it: the content leaves it out!");
    });

    it('fits its keys after the last change of a change set, not in between: a holder joins, and leaves', () => {
        // BetaOrg joins AlphaOrg, as example A1 did it: the keys and the quorum in either order.
        const joined = [
            '78ec2b6e773f9c24ec1ae586e7a07f78b66feb8608e3efc7d0fe3bb9220f680c',
            '77bae89f5183cc6e0a6d05c68d09a63fe2c7ed2b0bddec469e9ca6b9f677b40c',
        ] as const;

        expect(outcome([operator('minConsensus', 2), ...keysOf(1)], joined, REVISION[0])).toBe('taken');
        expect(outcome([...keysOf(1), operator('minConsensus', 2)], joined, REVISION[0])).toBe('taken');

        // GammaOrg joins the two: two of three decide, as before.
        expect(
            outcome(
                keysOf(2),
                [
                    '0cc8ef3a3069195678edb384b44d5edd33b2c590cb2d7bdc6260f2ae024b33c4',
                    '4fd809c577033d129aa3db42d07860900db1aebf7d18adabdc275837697b4c4f',
                ],
                REVISION[1],
            ),
        ).toBe('taken');

        // GammaOrg leaves again, then BetaOrg: the quorum of one is removed, not given as 1.
        expect(
            outcome(keysOf(1), [
                '76cbf6db0d712dce281f98f5df86a2381389c9208e80e989b1d75614b3c49409',
                '3bb94d2832cd8c556230cf4a868ab9ade8ba6082e79053a8385151dd2fd0564d',
            ]),
        ).toBe('taken');
        expect(
            outcome(
                [...keysOf(0), operator('minConsensus')],
                [
                    '27109ba11a1ec0f0855d4b033e936e8ea3ca5eab1a78d7c1f9d09916ef037a5f',
                    '5c6d8ed3707bdff0a4d9245ce299646f0694f5e5230e6672f50a9fa1438a8750',
                ],
            ),
        ).toBe('taken');
    });

    it('is refused of the version after the change set in the words of the quorum alone, of no change', () => {
        const occ = "the roaming network operator 'OCC'";

        // The keys without the quorum, the quorum without the keys.
        expect(outcome(keysOf(1), undefined, REVISION[0])).toBe(
            `The minConsensus 1 of ${occ} must be more than half of the 2 holders of its signing keys!`,
        );
        expect(
            outcome(
                [
                    operator(
                        'identityKeys',
                        (get((REVISION[1] as RoamingNetwork).content, 'operator') as JSONObject)['identityKeys'],
                    ),
                ],
                undefined,
                REVISION[0],
            ),
        ).toBe(`The minConsensus 1 of ${occ} must be more than half of the 2 holders of its identity keys!`);
        expect(outcome([operator('minConsensus', 2)], undefined, REVISION[0])).toBe(
            `The minConsensus 2 of ${occ} needs signing keys of as many holders, not of 1!`,
        );
        expect(outcome(keysOf(0))).toBe(`The minConsensus 2 of ${occ} needs signing keys of as many holders, not of 1!`);

        expect(outcome([operator('minConsensus', 9)])).toBe(
            `The minConsensus 9 of ${occ} needs signing keys of as many holders, not of 3!`,
        );
        expect(outcome([operator('minConsensus')])).toBe(
            `The minConsensus 1 of ${occ} must be more than half of the 3 holders of its signing keys!`,
        );
        expect(outcome([operator('minConsensus')], undefined, REVISION[1])).toBe(
            `The minConsensus 1 of ${occ} must be more than half of the 2 holders of its signing keys!`,
        );

        // Before what the roaming network refuses of its key statement.
        expect(outcome([operator('minConsensus', 3)])).toBe(`The key statement of ${occ} states the minConsensus 2, not its 3!`);
        expect(outcome([...keysOf(2), operator('minConsensus', 3)], undefined, REVISION[1])).toBe(
            `The key statement of ${occ} states the minConsensus 2, not its 3!`,
        );

        // What a change gives is read at once, and a quorum of one is no value the content holds.
        expect(outcome([operator('minConsensus', 0)])).toBe(
            'Change 0: The minConsensus of a roaming network operator must be a whole number from 1 to 255!',
        );
        for (const before of [QA, REVISION[0]])
            expect(outcome([operator('minConsensus', 1)], undefined, before)).toBe(
                `Change 0: the property 'minConsensus' of ${occ} is given as '1', which the content does not hold at all!`,
            );
    });
});
