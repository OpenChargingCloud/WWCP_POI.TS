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

import { required, POIError } from '../../errors.ts';
import { ordinal } from '../../json/canonical.ts';
import { type JSONObject, get, asText } from '../../json/value.ts';
import type { POIPublicKey } from '../../keys.ts';
import { ignoringCase } from '../../network/identifications.ts';
import { invalidGroupOrOffer, invalidPaymentOption } from '../../network/references.ts';
import type { RoamingNetwork } from '../../network/roamingNetwork.ts';
import { trimmed } from '../../network/versionTexts.ts';
import type { ChangeSet } from '../changeSet.ts';
import { PARTY_CHILD_TYPES } from './catalog.ts';
import { objectsOf, sameId } from './entities.ts';
import { partiesOf } from './owners.ts';
import { partyChildOf } from './parties.ts';

/**
 * The error, when a release of the version before has another version after the change set, also removed and added again
 * (4.1, `ChangedTransparencySoftwareVersion`): a new version is a new release, so that a certificate naming a release names
 * the version that was assessed. Releases and versions compare as WWCP_POI compares them, without case, versions trimmed.
 */
export function changedReleaseVersion(before: JSONObject, after: JSONObject): string | undefined {
    const releasesOf = (content: JSONObject): JSONObject[] =>
        objectsOf(get(content, 'transparencySoftwareManufacturers')).flatMap(manufacturer =>
            objectsOf(get(manufacturer, 'transparencySoftware')),
        );

    const versionOf = (release: JSONObject): string => trimmed(asText(get(release, 'version') ?? ''));
    const versions = new Map(releasesOf(before).map(release => [ignoringCase(asText(release['@id'])), versionOf(release)]));

    for (const release of releasesOf(after)) {
        const was = versions.get(ignoringCase(asText(release['@id'])));
        const is = versionOf(release);

        if (was !== undefined && ignoringCase(was) !== ignoringCase(is))
            return `The version of the transparency software release '${asText(release['@id'])}' can not be changed from '${was}' to '${is}': a new version is a new release!`;
    }

    return undefined;
}

/**
 * Who states a certificate the change set adds or changes (4.1, `CertificateStatedByError`): the roaming network operator,
 * signing it in place of a conformity assessment body without signing keys in the version before, names itself as its
 * `statedBy`, `roamingNetworkOperator`; a body signing it itself, with its keys, names none. So a reader of a proof tells
 * them apart also once the body has keys (csharp-review 15).
 */
export function checkStatedBy(before: RoamingNetwork, content: JSONObject, changeSet: ChangeSet): void {
    const type = required(PARTY_CHILD_TYPES['ConformityCertificate'], 'Certificates are children of their bodies!');
    const keyless = objectsOf(get(before.content, type.parents))
        .filter(body => objectsOf(get(body, 'signingKeys')).length === 0)
        .map(body => asText(body['@id']));

    for (const change of changeSet.changes) {
        const found =
            change.entityType === 'ConformityCertificate' && change.kind !== 'Remove'
                ? partyChildOf(content, type, change.entityId)
                : undefined;

        if (found === undefined) continue;

        const certificateId = asText(found.child['@id']);
        const bodyId = asText(found.party['@id']);
        const statedBy = get(found.child, 'statedBy');

        // Another name than the one of the roaming network operator is refused before, where the certificate is read again
        // after the change that names it, "Change N: …", as a version naming it is refused when read (certificates.ts).

        const byOperator = keyless.some(id => sameId(id, bodyId));

        if (byOperator !== (statedBy !== undefined))
            throw new POIError(
                byOperator
                    ? `The certificate '${certificateId}' of the conformity assessment body '${bodyId}' without signing keys is stated by the roaming network operator in its place: its statedBy is 'roamingNetworkOperator'!`
                    : `The certificate '${certificateId}' of the conformity assessment body '${bodyId}' is stated by the body itself, with its keys: it names no statedBy!`,
            );
    }
}

/**
 * A key keeps its holder (4.1): a version naming a key of a party with another holder than the version before, or with one
 * where that named none or none where that named one, is refused, as the C# implementation refuses it. So no holder counts
 * twice in a quorum by naming a key of its own as another's.
 */
export function checkKeyHolders(before: RoamingNetwork, after: RoamingNetwork): void {
    const keysOf = (network: RoamingNetwork): Map<string, { party: string; key: POIPublicKey }> => {
        const keys = new Map<string, { party: string; key: POIPublicKey }>();

        const add = (type: string, id: string, partyKeys: readonly POIPublicKey[]): void => {
            for (const key of partyKeys) keys.set(`${type}:${id}:${key.id}`, { party: `${type} '${id}'`, key });
        };

        if (network.operator !== undefined)
            add('RoamingNetworkOperator', network.operator.id, [
                ...network.operator.identityKeys,
                ...network.operator.signingKeyCertificates.map(certificate => certificate.signingKey),
            ]);

        for (const party of partiesOf(network).values()) add(party.type, party.id, [...party.identityKeys, ...party.signingKeys]);

        return keys;
    };

    const holders = keysOf(before);

    for (const [where, { party, key }] of keysOf(after)) {
        const previous = holders.get(where);

        if (previous !== undefined && previous.key.holder !== key.holder)
            throw new POIError(
                `The key '${key.id}' of the ${party} keeps its holder ${previous.key.holder === undefined ? 'none' : `'${previous.key.holder}'`}, not ${key.holder === undefined ? 'none' : `'${key.holder}'`}!`,
            );
    }
}

/** A move may temporarily leave a group incomplete. Check all operators after the last change in ordinal ID order. */
export function checkOperatorChanges(content: JSONObject): void {
    const groupOrOffer = objectsOf(get(content, 'chargingStationOperators'))
        .sort((left, right) => ordinal(asText(left['@id']), asText(right['@id'])))
        .map(operator => invalidGroupOrOffer(operator) ?? invalidPaymentOption(operator))
        .find(error => error !== undefined);

    if (groupOrOffer !== undefined) throw new POIError(groupOrOffer);
}
