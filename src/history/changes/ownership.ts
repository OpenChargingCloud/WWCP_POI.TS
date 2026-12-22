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

import { toTimestamp } from '../../common.ts';
import { POIError } from '../../errors.ts';
import { isObject, get, isArray, type JSONValue, sameValue } from '../../json/value.ts';
import { POIPublicKey, type KeyUsage, KeyUsages } from '../../keys.ts';
import type { RoamingNetwork } from '../../network/roamingNetwork.ts';
import { SigningKeyCertificate } from '../../proofs/signingKeyCertificate.ts';
import type { ChangeSet } from '../changeSet.ts';
import { type Change, entityPropertyName } from '../changeSet.ts';
import { PARTIES, PARTY_CHILDREN } from './catalog.ts';
import { sameId } from './entities.ts';
import { type Owner, partiesOf, type Earlier, mayAll, usagesOf, ownerOf } from './owners.ts';

const isOwnerList = (owned: Owner | readonly Owner[]): owned is readonly Owner[] => Array.isArray(owned);

/** A change as WWCP_POI names it where it needs signatures: its kind, its entity and the property it changes, if any. */
function describeChange(change: Change, index: number): string {
    const property = entityPropertyName(change);
    return `Change ${index}: ${change.kind} of the ${change.entityType} '${change.entityId}'${property === undefined ? '' : ` ('${property}')`}`;
}

/**
 * A party is added with at least one signing and one identity key, a grid operator or a conformity assessment body not
 * taking part with none at all, and without the children it adds on its own; it always keeps at least one of each kind
 * (`TryCheckPartyChange`).
 */
function checkPartyChange(change: Change, index: number): void {
    if (change.entityType !== 'RoamingNetworkOperator' && !PARTIES.has(change.entityType)) return;

    if (change.kind === 'Add') {
        const party = change.newValue;

        if (!isObject(party)) return;

        const withoutKeys =
            (change.entityType === 'GridOperator' || change.entityType === 'ConformityAssessmentBody') &&
            get(party, 'signingKeys') === undefined &&
            get(party, 'identityKeys') === undefined;

        if (!withoutKeys)
            for (const property of ['signingKeys', 'identityKeys']) {
                const keys = get(party, property);
                if (!isArray(keys) || keys.length === 0)
                    throw new POIError(
                        `Change ${index}: the ${change.entityType} '${change.entityId}' must be added with its ${property}!`,
                    );
            }

        const child = (PARTY_CHILDREN[change.entityType] ?? []).find(property => {
            const children = get(party, property);
            return isArray(children) && children.length > 0;
        });

        if (child !== undefined)
            throw new POIError(
                `Change ${index}: the ${change.entityType} '${change.entityId}' must be added without its ${child}: they are its own to add!`,
            );

        return;
    }

    const keyProperty =
        change.propertyName === 'signingKeys' ||
        change.propertyName === 'identityKeys' ||
        (change.entityType === 'RoamingNetworkOperator' && change.propertyName === 'signingKeyCertificates');

    if (
        keyProperty &&
        (change.kind === 'RemoveProperty' ||
            (change.kind === 'UpdateProperty' && !(isArray(change.newValue) && change.newValue.length > 0)))
    )
        throw new POIError(
            `Change ${index}: the ${change.entityType} '${change.entityId}' must keep at least one of its ${change.propertyName}!`,
        );
}

/**
 * Checks the signatures of a change set against the version it is applied to (4.1): every signature valid, by a key of a
 * party of the version valid at `createdAt` or by a new identity key of one of its changes (proof of possession); for every
 * owner of one of its changes a signature by a key that owner names that may sign the usage of what it changes; where the
 * roaming network operator owns a change, signatures of `minConsensus` of its holders, except for a holder
 * renewing only its own signing key certificates with its identity key.
 */
export function checkOwnership(before: RoamingNetwork, changeSet: ChangeSet): void {
    const createdAt = changeSet.createdAt;
    const parties = partiesOf(before);
    const rno = before.operator;
    const rnoSigning = rno?.signingKeys ?? [];
    const rnoIdentity = rno?.identityKeys ?? [];
    const minConsensus = rno?.minConsensus ?? 1;

    // Who owns what an earlier change of this change set adds or removes.
    const earlier: Earlier = {
        energyMeterChildren: new Map(),
        embedded: new Map(),
        gridPoints: new Map(),
        removedParties: new Set(),
    };

    // The identity keys its changes enter anew, by change: each must sign it.
    const newIdentityKeys: POIPublicKey[] = [];
    const newIdentityKeysOf = new Map<number, POIPublicKey[]>();

    changeSet.changes.forEach((change, index) => {
        let keys: JSONValue | undefined;

        if (PARTIES.has(change.entityType) && change.kind === 'Add' && isObject(change.newValue))
            keys = get(change.newValue, 'identityKeys');
        else if (
            (PARTIES.has(change.entityType) || change.entityType === 'RoamingNetworkOperator') &&
            change.kind === 'UpdateProperty' &&
            change.propertyName === 'identityKeys'
        )
            keys = change.newValue;

        if (keys === undefined) return;

        const known =
            change.entityType === 'RoamingNetworkOperator'
                ? rnoIdentity
                : (parties.get(`${change.entityType}:${change.entityId}`)?.identityKeys ?? []);

        for (const key of POIPublicKey.parseAll(keys, `identity keys of change ${index}`))
            if (!known.some(knownKey => knownKey.id === key.id)) {
                newIdentityKeys.push(key);
                newIdentityKeysOf.set(index, [...(newIdentityKeysOf.get(index) ?? []), key]);
            }
    });

    const allKeys = new Map<string, POIPublicKey>();

    for (const key of [
        ...rnoSigning,
        ...rnoIdentity,
        ...[...parties.values()].flatMap(party => [...party.signingKeys, ...party.identityKeys]),
        ...newIdentityKeys,
    ])
        allKeys.set(key.id, key);

    // The keys of the parties of the version, with the party naming them.
    const partyKeys = [
        ...(rno === undefined
            ? []
            : [...rnoSigning, ...rnoIdentity].map(key => ({ party: `RoamingNetworkOperator '${rno.id}'`, key }))),
        ...[...parties.values()].flatMap(party =>
            [...party.signingKeys, ...party.identityKeys].map(key => ({ party: `${party.type} '${party.id}'`, key })),
        ),
    ];

    // Every signature valid, by a known key, a key of a party valid at createdAt (`TryGetSigners`): also one besides the
    // signatures of the owners. A new identity key proves its possession only, also one valid only later.
    const valid = new Set<string>();

    changeSet.signatures.forEach((signature, index) => {
        const key = allKeys.get(signature.keyId);

        if (key === undefined)
            throw new POIError(
                `Signature ${index}: the key '${signature.keyId}' is no key of a party of the roaming network '${before.id}'!`,
            );

        for (const partyKey of partyKeys.filter(item => item.key.id === signature.keyId))
            if (!partyKey.key.isValidAt(createdAt))
                throw new POIError(
                    `Signature ${index}: the key '${partyKey.key.id}' of the ${partyKey.party} is not valid at ${toTimestamp(createdAt)}!`,
                );

        try {
            changeSet.verifySignature(signature, key);
        } catch (e) {
            throw new POIError(
                `Signature ${index} ('${signature.keyId}') is invalid: ${e instanceof Error ? e.message : String(e)}`,
            );
        }

        valid.add(signature.keyId);
    });

    const signedValid = (key: POIPublicKey): boolean => valid.has(key.id) && key.isValidAt(createdAt);

    // Section 4.1 permits one identity holder to renew only its own certificates, as WWCP_POI3 decides it
    // (RoamingNetwork.OwnSigningKeysHolderOf): what the change adds and removes, compared with the authenticated version as
    // multisets of certificates, are certificates of one holder only, whose identity key signed it. A certificate it can
    // not read names no holder, and the quorum of the roaming network operator is needed.
    function renewsOwnCertificates(change: Change): boolean {
        if (
            rno === undefined ||
            change.entityType !== 'RoamingNetworkOperator' ||
            change.propertyName !== 'signingKeyCertificates' ||
            (change.kind !== 'UpdateProperty' && change.kind !== 'RemoveProperty') ||
            !sameId(change.entityId, rno.id)
        )
            return false;

        const changed =
            change.kind === 'RemoveProperty'
                ? []
                : isArray(change.newValue) && change.newValue.every(isObject)
                  ? [...change.newValue]
                  : undefined;
        if (changed === undefined) return false;

        const added = [...changed];
        const removed: JSONValue[] = [];
        for (const certificate of rno.signingKeyCertificates) {
            const same = added.findIndex(entry => sameValue(entry, certificate.json));
            if (same >= 0) added.splice(same, 1);
            else removed.push(certificate.json);
        }

        let holder: string | undefined;
        for (const entry of [...added, ...removed]) {
            let entryHolder: string;
            try {
                entryHolder = SigningKeyCertificate.parse(entry).signingKey.holderOrUnnamed;
            } catch {
                return false;
            }
            if (holder !== undefined && holder !== entryHolder) return false;
            holder = entryHolder;
        }

        return rnoIdentity.some(key => signedValid(key) && key.holderOrUnnamed === holder);
    }

    // Whether the roaming network operator signs in the place of an owner (`SignerOf`): a party of this version without
    // signing keys.
    const inPlaceOf = (owner: Owner): boolean =>
        owner.kind === 'party' &&
        owner.keys === 'signing' &&
        owner.inPlace !== false &&
        parties.get(`${owner.type}:${owner.id}`)?.signingKeys.length === 0;

    const rnoInWords =
        rno === undefined
            ? 'the roaming network operator, of which this roaming network has none'
            : `the roaming network operator '${rno.id}'`;

    /** Who may sign a change with which kind of key, as WWCP_POI3 names it (`TryGetOwners`). */
    interface Signer {
        readonly name: string;
        readonly kind: 'signing' | 'identity';
        /** How many holders of its keys must sign. */
        readonly quorum: number;
        /** Its keys of this kind, and the sets of usages of which a signing key must name all of one (`UsagesOf`). */
        readonly keys: readonly POIPublicKey[];
        readonly usages: ReadonlyArray<readonly KeyUsage[]>;
    }

    const rnoSigner = (kind: Signer['kind'], usages: readonly KeyUsage[] = [KeyUsages.Party]): Signer => ({
        name: rnoInWords,
        kind,
        quorum: minConsensus,
        keys: kind === 'identity' ? rnoIdentity : rnoSigning,
        // Also `party` alone, the usage of everything it owns.
        usages: usages.length === 1 && usages[0] === KeyUsages.Party ? [usages] : [usages, [KeyUsages.Party]],
    });

    // The signers of an owner, in the order of WWCP_POI3: the roaming network operator in the place of a party without
    // signing keys, and its identity keys as well where it recovers the keys of a party.
    const signersOf = (owner: Owner, change: Change): Signer[] => {
        const kinds: Signer['kind'][] = owner.keys === 'signingOrIdentity' ? ['signing', 'identity'] : [owner.keys];
        if (owner.kind === 'rno') return kinds.map(kind => rnoSigner(kind));

        const usages = usagesOf(change, owner.usage);
        if (inPlaceOf(owner)) return [rnoSigner('signing', usages)];

        const party = parties.get(`${owner.type}:${owner.id}`);
        return [
            ...kinds.map(kind => ({
                name: `the ${owner.type} '${owner.id}'`,
                kind,
                quorum: 1,
                keys: (kind === 'identity' ? party?.identityKeys : party?.signingKeys) ?? [],
                usages: [usages],
            })),
            ...(owner.keys === 'signing' ? [] : [rnoSigner('identity')]),
        ];
    };

    // Whether a key of a signer may sign the change: a signing key by its usages, an identity key everything its party owns.
    const mayKey = ({ kind, usages }: Signer, key: POIPublicKey): boolean =>
        kind === 'identity' || usages.some(all => mayAll(key, all));

    // Whether one of the signers of a change signed it, by as many holders as its quorum needs: its holders are counted
    // together over all kinds of its keys that may sign the change, each once (4.1, Quorum).
    const isSigned = (signers: readonly Signer[]): boolean => {
        const holders = new Map<string, Set<string>>();
        return signers.some(signer => {
            const signed = holders.get(signer.name) ?? new Set<string>();
            holders.set(signer.name, signed);
            for (const key of signer.keys) if (signedValid(key) && mayKey(signer, key)) signed.add(key.holderOrUnnamed);
            return signed.size >= signer.quorum;
        });
    };

    // The signature a change needs, in the words of WWCP_POI3 (`TryCheckOwners`): of each of its signers once, by as many
    // holders as its quorum needs; the usages a signing key must name where one signed that names none of them, so that its
    // signer learns why.
    const signatureOf = (signers: readonly Signer[]): string => {
        const usagesNamed = signers.some(signer => signer.keys.some(key => signedValid(key) && !mayKey(signer, key)));
        const words = signers.map(({ name, kind, quorum, usages }) => {
            const anyOf = usages.map(all => all.map(usage => `'${usage}'`).join(' and ')).join(' or ');
            return (
                (quorum > 1
                    ? `${kind} keys of ${quorum} holders of ${name}`
                    : `a${kind === 'identity' ? 'n' : ''} ${kind} key of ${name}`) +
                (kind === 'signing' && usagesNamed ? ` that may sign ${anyOf}` : '')
            );
        });
        return `${signers.some(({ quorum }) => quorum > 1) ? 'signatures' : 'a signature'} by ${[...new Set(words)].join(' or ')}`;
    };

    // Change by change as WWCP_POI3 checks them (`TryCheckOwners`): signed by its owners, a valid change of a party, and
    // signed by every identity key it enters, the proof that its party holds it.
    changeSet.changes.forEach((change, index) => {
        checkOwners(change, index);
        checkPartyChange(change, index);

        for (const key of newIdentityKeysOf.get(index) ?? [])
            if (!valid.has(key.id))
                throw new POIError(
                    `${describeChange(change, index)} needs a signature by the new identity key '${key.id}' of ${change.entityType === 'RoamingNetworkOperator' ? 'the roaming network operator' : `the ${change.entityType}`} '${change.entityId}', as the proof that it holds it!`,
                );
    });

    // One of its owners signs a change, e.g. of a grid connection point its grid operator or its maintainer, or one holder
    // of the roaming network operator the certificates of its own signing keys.
    function checkOwners(change: Change, index: number): void {
        const owned = ownerOf(before.content, change, index, earlier);
        const signers = (isOwnerList(owned) ? owned : [owned]).flatMap(owner => signersOf(owner, change));

        if (!isSigned(signers) && !renewsOwnCertificates(change))
            throw new POIError(`${describeChange(change, index)} needs ${signatureOf(signers)}!`);
    }
}
