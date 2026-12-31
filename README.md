# WWCP POI for TypeScript

[![CI](https://github.com/OpenChargingCloud/WWCP_POI.TS/actions/workflows/ci.yml/badge.svg)](https://github.com/OpenChargingCloud/WWCP_POI.TS/actions/workflows/ci.yml)
[![Nightly](https://github.com/OpenChargingCloud/WWCP_POI.TS/actions/workflows/nightly.yml/badge.svg)](https://github.com/OpenChargingCloud/WWCP_POI.TS/actions/workflows/nightly.yml)
[![npm](https://img.shields.io/npm/v/@open-charging-cloud/wwcp-poi)](https://www.npmjs.com/package/@open-charging-cloud/wwcp-poi)

Verifies what a roaming network of [WWCP/POI](https://github.com/OpenChargingCloud/WWCP_POI) publishes about its
charging stations and their tariffs, from the **trust anchor** of the roaming network alone: the QR code its operator
publishes, naming the identity keys of the operator and its quorum.

An EV driver's app selects a charging station; this library downloads the proof of the station and the price statements
of its EVSEs, and checks that the station, its EVSEs as they are at runtime, the charging tariffs they take and the
prices of the moment are the ones the roaming network operator attested and the charging station operator signed - before
charging begins. Months later, e.g. disputing an invoice, the evidence the app kept proves which price applied, witnessed
by checkpoints. The same proof gives the public keys of the energy meters, with which
[ChargyCore.TS](https://github.com/OpenChargingCloud/ChargyCore.TS) checks the signed meter values of the session, and the
transparency software and its certificate that say who checks them.

Everything is calculated as the C# implementation calculates it, byte for byte: the canonical JSON and the deterministic
CBOR of Styx, ETags, the effective tree with templates (section 8 of the specification), commit and checkpoint
identifications of every epoch, and COSE keys and their thumbprints. Signatures are verified in all 24 algorithms of
section 4: ECDSA over the NIST and Brainpool curves and secp256k1, Ed25519, Ed448, RSA (PSS and PKCS #1 v1.5),
ML-DSA-44/65/87 and the composite ML-DSA-44-Ed25519.


## External review

Start with the [audit guide](docs/audit/README.md) for a reproducible offline decision.
The [requirements](docs/audit/requirements.md) and [traceability matrix](docs/audit/traceability.md)
link verification rules to code, positive and negative tests, trace steps and refusal codes.
Read the [trust model](docs/audit/trust-model.md) and [threat model](docs/audit/threat-model.md)
before interpreting a result. Run `npm run audit:check` for consistency and `npm run audit:test`
to check the mappings against a fresh Node test report.
On Node 26, use `npm run audit:package` to prepare a [revision-bound audit package](docs/audit/package.md)
with the source snapshot, bundle, test evidence, coverage, dependency inventories and integrity manifest.
The [specification review](docs/audit/specification-review.md) links tested rules and identifies responsibilities outside the verifier.
Check the [software boundary](docs/audit/software-separation.md) and
[reproduce the distribution](docs/audit/reproducibility.md) before signing a clean audit archive.

## Status

**0.10.0 is prepared, not yet published to npm.** It erases from archive segments all below what is erased, in the commits
and the price and status statements as well, recognizes outdated answers of servers, and takes trust anchors only with
URLs every verifier reads alike. Archive segments redacted with 0.9.0 should be redacted again. See
[the changelog](CHANGELOG.md#0100-prepared-not-yet-published) for the changes and migration requirements.

**0.9.0, published to npm on 22 December 2026, is the latest release.** It reads calibration laboratories as a party of
their own and verifies the XML calibration certificate of the PTB, creates signed
[verification reports](docs/audit/verification-report.md) that can be replayed offline, archives observations, compares
several servers and limits every call of the HTTP client in total. No vector of WWCPPOIConformanceTests deviates. See
[the changelog](CHANGELOG.md) for the changes and migration requirements: Node.js 24.11 is required, and calibration
laboratories are no conformity assessment bodies any more. POI attestations, checkpoints and witnesses retain their own
signature policies beside the [composite meter profiles](https://github.com/OpenChargingCloud/WWCP_POI.TS/blob/master/docs/composite-meter-keys.md)
of measurement keys. Local trust contexts, compact trust transitions and session, meter and price publication
verification are specified in sections 13 and 14 of `SPECIFICATION.md`; a package release does not establish production
witness services or independently verified actual measurement time.

**Milestone 1: the examples of WWCP_POI, checked in TypeScript.** The examples A1 to A17 of
[WWCP_POI/examples](https://github.com/OpenChargingCloud/WWCP_POI/tree/master/examples) are checked from what the C#
examples publish, as their `Validate()` methods check them, and the same for proofs of charging stations the C#
implementation makes: in the tests from the run of WWCP_POI `9634070` vendored here, and every night from a new run of
WWCP_POI master, with new keys. EV Taler phase 2, which example A16 shows, is also checked on the proof of example A15
and probed against WWCP_POI3. See [Tests](#tests).

What a review of the C# implementation found while porting it is in
[docs/csharp-review.md of WWCPPOIConformanceTests](https://github.com/OpenChargingCloud/WWCPPOIConformanceTests/blob/master/docs/csharp-review.md),
cited here as *csharp-review N*.

Whether both implementations really calculate, take and refuse the same is the business of
[WWCPPOIConformanceTests](https://github.com/OpenChargingCloud/WWCPPOIConformanceTests): golden test vectors, run against
this library and the C# implementation alike, and where they differ, written down and pinned
([docs/implementation-deviations.md](https://github.com/OpenChargingCloud/WWCPPOIConformanceTests/blob/master/docs/implementation-deviations.md)).
This repository vendors the vectors and runs them in its own suite (`tests/conformance.test.ts`).


## Calendar rules for replay

Store the exported `TIME_ZONE_DATABASE_VERSION` with the verifier version when archiving tariff decisions.
Zone names are case-sensitive, including aliases. The checked-in IANA data supplies both names and offsets
on every platform. See [calendar data and review](docs/audit/software-separation.md) for update and projection rules.

## Installation

From npm, as [`@open-charging-cloud/wwcp-poi`](https://www.npmjs.com/package/@open-charging-cloud/wwcp-poi):

```bash
npm install @open-charging-cloud/wwcp-poi
```

ESM, Node 24.11.0 or newer, browsers and React Native alike: no `node:*` module, no `Buffer`, no WebCrypto. The
cryptography is [`@vanaheimr/cose`](https://github.com/Vanaheimr/COSE.TS) on the `@noble` family, the CBOR codec
[`@vanaheimr/metrological-cbor`](https://github.com/Vanaheimr/MetrologicalCBOR.TS), the XML calibration certificates of the PTB are
read and checked against their schemas by [`@vanaheimr/dcc`](https://github.com/Vanaheimr/DCC.TS); their XML signatures
are checked here, by `@vanaheimr/cose`.


## An app: a charging station and its prices

```ts
import { POIClient } from '@open-charging-cloud/wwcp-poi';

// The text of the QR code of the roaming network, as scanned, e.g. from the website of its operator.
const client  = new POIClient('WWCP/TA-2:B7LJ683VCBCACVCC$C6REF6B…');

// GET ~/RNs/QA/EVSEs/DE*GEF*E1*1/proof and …/priceStatements, from the first server of the trust anchor whose answer verifies.
const checked = await client.chargingStation({ evseId: 'DE*GEF*E1*1' });

checked.station.roamingNetwork.name;                 // 'Quality Assurance', as the operator signed it, not as the QR code says
checked.station.chargingStation;                     // the station as it is at runtime, with what its templates give it
checked.station.tariffs.get('DE*GEF*E1*1');          // the charging tariffs the EVSE takes
checked.station.manufacturer?.model;                 // its model, as its manufacturer states it: revisions, firmware, ratings
checked.station.energyMeters;                        // with their public keys, for transparency software
checked.station.energyMeterModels;                   // per meter: its manufacturer and model
checked.station.certificates;                        // of the station and its meters: each for a model, with its components
checked.station.transparencySoftware;                // per meter: the release, its manufacturer, the certificates naming it
checked.prices.get('EVSE:DE*GEF*E1*1')?.statement;   // the price statement valid now, signed by DE*GEF
checked.documents;                                   // as they came: keep them as evidence of the session
```

What is checked (sections 8.4 to 8.6, 12.4 of the specification):

- the proof leads to a root, the `effectiveTree` ETag of a version of the roaming network;
- the key statement of the roaming network operator the proof gives is signed by identity keys the trust anchor pins, of
  as many holders as its `minConsensus` requires, counted as the trust anchor names them per holder, names their holders
  so as well, and is valid now;
- attestations of that root, valid now - signed then or before, until their `validUntil`, at most a day later - by
  signing keys of the operator, valid when they attested and now, each certified by a trusted identity key of its
  holder, come from as many holders, each counted for the holder of that identity key as the trust anchor knows it;
- each price statement is signed by a signing key of the charging station operator that the proof gives and that may sign
  `priceStatements`, names only charging tariffs of its EVSE, and chains with the statements before it; it is current no
  longer than its key.

A server that gives an older price than the app already saw is found out where the app keeps what it saw: see
[A server giving an older price](#a-server-giving-an-older-price).

The client waits for each document at most `timeout` milliseconds (30 s by default) and reads at most `maxResponseSize`
bytes of it (16 MiB by default, 2 MiB for a trust list) before it parses anything; a `Content-Type` that is not JSON is
refused. A server that fails one of these is passed over like one that does not answer. Where the caller's `signal`
aborts, no further server is asked, and the reason of the abort is thrown.

```ts
const client = new POIClient(trustAnchor, { timeout: 10_000, maxResponseSize: 4 * 1024 * 1024 });
```

The servers share the time of a call, 30 s by default: each one asked has an equal share of the time left, the last one all
of it, so that a server that does not answer leaves the next ones theirs.

Each call shares [transport and verification limits](docs/resource-limits.md#online-requests) across servers.

For offline replay, pass `retainOriginalBytes: true` to the constructor or to `POIClient.trustList`.
The result includes `originalBytes` for the successful downloads, keyed like `documents`. For example,
`parseJSONBytes(result.originalBytes.chargingStationProof)` recovers the parsed station proof.
Store the returned byte arrays before modifying them. These are the JSON body bytes exposed by Fetch after
HTTP content decoding. Whitespace is preserved. The signatures cover the protocol's canonical inputs.
Archive caller-supplied QI-Digital documents separately.

The client prefers the response stream, then `arrayBuffer()`. Both use the same strict UTF-8 decoding
and BOM rejection as `parseJSONBytes`. A custom adapter exposing only `text()` remains usable when
retention is off. Its original encoding cannot be checked or recovered. Only a stream can enforce the
size limit while reading when Content-Length is missing.

When a roaming network moves into a new epoch and replaces the keys of its operator (example A11), its operator publishes
a new QR code: a key statement signed only by the new keys is refused under the old trust anchor. A verifier that follows
the history commit by commit follows the keys as well (`OperatorTrust.followedBy`), and finds the new trust anchor naming
the keys it followed.

Without the client, the same with documents of any source:

```ts
import { TrustAnchor, verifyChargingStation, verifyPriceStatements } from '@open-charging-cloud/wwcp-poi';

const anchor   = TrustAnchor.parse(qrCodeText);
const station  = verifyChargingStation(anchor, proofJSON, { evseId: 'DE*GEF*E1*1' });
const prices   = verifyPriceStatements(station, priceStatementsJSON);
```

Who checks the meter (example A13): the certificates the station and its energy meters name, each of a conformity
assessment body for a model of charging stations or of energy meters, in hardware revisions and firmware versions, with
its components, the transparency software and, of a station, the meters it mounts; and the transparency software each
meter, and a station signing measurements itself, names with its legal status, proven by the certificates naming it.
POI proves who states them, not that they are true. `statedBy` tells whether the body states a certificate or the
roaming network operator in its place, as the certificate says, and `forThisModel` whether it is for the model, the
hardware revision and the firmware version of what names it (csharp-review 15, 16, 17).

```ts
for (const { namedBy, certificate, body, statedBy, forThisModel } of station.certificates)
    console.log(namedBy.entityId, certificate['@id'], certificate['legislation'], body['@id'], statedBy, forThisModel);

for (const { namedBy, legalStatus, release, manufacturer, certificates } of station.transparencySoftware)
    console.log(namedBy.entityId, legalStatus, release['version'], manufacturer['craRole'], certificates.map(({ certificate }) => certificate['@id']));
```

Months later, the evidence of the session (example A10): the station proof attested and the price statement valid as
charging began, the commit of the station proof and the statement each proven to be part of checkpoints the trusted
witnesses signed:

```ts
import { parseEvidence, parseTrustedWitnesses, verifyEvidence } from '@open-charging-cloud/wwcp-poi';

// driver/evidence-DE_GEF_E1_1.json, as the app of example A10 keeps it
const evidence = verifyEvidence(parseEvidence(keptJSON), { witnesses: parseTrustedWitnesses(witnessesJSON), requiredWitnesses: 2 });
```


## The traffic report: the status of an EVSE, live

The status of an EVSE, its energy status and the price shown at this moment are the runtime status of the head of the
history (example A12), pushed over the WebSocket `~/RNs/{RN_Id}/history/ws` the moment they change. They are unsigned,
as trustworthy as the server telling them, and no evidence: a price that has to be provable is a price statement. A
commit pushed with them is signed like every other, and checked like every other.

```ts
import { RuntimeStatus, parseFrame, parseStatusUpdate, subscribeRequest } from '@open-charging-cloud/wwcp-poi';

const status = RuntimeStatus.fromSnapshot(snapshotJSON);      // the runtime status beside the head, not part of its version
socket.send(subscribeRequest('1'));                         // [2,"1","subscribe",{"topics":["statusUpdates", …, "commits"]}]

socket.onmessage = event => {
    const frame = parseFrame(event.data);                    // [6, id, action, payload]: a push
    if (frame.type === 'push' && frame.action !== 'commit')
        status.apply(parseStatusUpdate(frame.payload));     // the latest timestamp wins: a late report is 'Outdated'
};

status.get('EVSE', 'DE*GEF*E1*1', 'status')?.value;         // 'charging'
```


## A charging station operator, a witness, a server: versions and histories

```ts
import { History, TrustAnchor, verifyVersion, verifyCheckpointSignatures } from '@open-charging-cloud/wwcp-poi';

// Example A1: a version of the roaming network and its commit, from the trust anchor alone.
const version = verifyVersion(TrustAnchor.parse(qrCodeText), networkJSON, commitJSON);
version.signedBy;     // [ 'AlphaOrg', 'BetaOrg', 'GammaOrg' ]

// Examples A4 to A6: join from the snapshot of a checkpoint, anchored in the trust anchor (10.5): its checkpoint signed as
// the roaming network operator by the holders the trust anchor requires; a snapshot of the head instead by the
// attestations it carries. Then take the commits since one by one, each checked as section 5.2 says: its change set
// signed by its owners, fitting the head, leading to the ETags of the commit. Signed commits and checkpoints are taken
// only with a verifier of their signatures.
let trust = version.trust;
const history = History.fromSnapshot(checkpointSnapshotJSON, {
    trustAnchor: TrustAnchor.parse(qrCodeText),
    verifyCommit: (commit, before, after) => {
        trust.verifyOperatorSignatures(commit.signatures, (s, key) => commit.verifySignature(s, key), 'the commit');
        trust = trust.followedBy(after);        // the keys its operator states anew, signed by those trusted
    },
    // A checkpoint is taken with the signatures that verified here, the others left out (S39).
    verifyCheckpoint: checkpoint => verifyCheckpointSignatures(checkpoint, trust, { witnesses, requiredWitnesses: 2 }).verified,
});

for (const commit of commitsSince)
    history.append(commit);

// Example A11: the final checkpoint closes the epoch; the next one starts from its version, its genesis the one every
// server makes, SHA-512 identifications and ML-DSA signatures from then on.
history.takeCheckpoint(finalCheckpointJSON);
const epoch2 = history.startNextEpoch();
epoch2.root.commit.id;    // the published genesis of epoch 2, 128 hexadecimal digits
```


## What is ported, and what is not yet

| | |
|---|---|
| Canonical JSON, deterministic CBOR (Styx) | complete, including Styx's string escaping and decimals as `System.Decimal` holds them |
| Keys, thumbprints, signatures | EC2, OKP, AKP and RSA COSE keys, read in the words of WWCP_POI; all signature algorithms of section 4; the key usages `infrastructure`, `tariffs`, `priceStatements`, `models`, `software`, `certificates`, `payments`, `party` |
| Trust anchors & discovery lists (8.6, 13.4) | QR code (`WWCP/TA-2:` and Base45 of CBOR), URL and JSON forms, read and written; key statements followed by succession; curator-signed trust and witness discovery lists (`TrustList`, `TrustListCuratorAnchor`, `verifyTrustList`, `reviewTrustList`, `applyTrustListSelection`, `POIClient.trustList`) with review-before-trust diffing and warning guards |
| Roaming networks | ETags `json`, `cbor`, `effectiveTree`; the roaming network operator, its key statement and certificates; the keys of every party and of the roaming network operator as WWCP_POI reads them, none twice, none both a signing and an identity key, no identity key naming usages; the identifications unique within the network (grid connection points, energy meters, parking entities, transparency software releases and certificates, energy meter templates and groups, groups of operators and providers, offers), each once, compared as the C# types compare them; transparency software releases and certificates identified under the manufacturer or body that has them (SPECIFICATION.md 4.1): its `@id`, a colon and a name without one, the prefix compared without case, also after a change set; hardware revisions, firmware versions and serial numbers as WWCP_POI reads them, not empty, no whitespace at either end, those of a model each once; certificates as WWCP_POI reads them, for exactly one model, with its versions and releases; the conformity assessment bodies issuing them as WWCP_POI reads them, a notified body number of four digits for one body only, the legislations they are notified for neither empty nor twice, in their ordinal order, a certificate only under one of them; the content as WWCP_POI writes it (SPECIFICATION.md 2): what it takes and writes otherwise is refused, as written again it would be another text than the one hashed (ordered lists out of their order or with untrimmed texts, lists it leaves out given empty or writes also empty left out, properties given as null, embedded objects naming a JSON-LD context, texts in languages not as Styx writes them or empty, timestamps not UTC to the millisecond, entities without their lastChange, parties without their name, identifications given as numbers, properties of keys and of EV Taler merchants and exchanges it does not read, their base URLs and currencies not as it writes them); the roaming network operator, its key statement and certificates, the tree hash algorithms and the identifications of entities in the words of WWCP_POI.; of every entity what its type in WWCP_POI3 neither writes nor reads, and values it writes otherwise (trimmed, with a scheme, in its case, coordinates as doubles, numbers, booleans and texts as their types, durations in whole ticks, opening times as Styx writes them, NUTS codes in upper case, countries of addresses by their alpha-3 codes, flags in the order of their values, each once, languages given by their numbers by their names), in the words of its written form since 3de830a ("the content leaves it out", "the content holds it as …"). Every entity WWCP_POI3 reads, as it reads it, refused in its words and order (`reading.ts`): JSON types, mandatory properties, values, identifications, names of enumerations, currencies, URLs, timestamps, texts in languages, data licenses, and what the constructor of each entity refuses of what it read; the references the constructor of the roaming network checks, with the identifications unique within it, in its order (`references.ts`): manufacturers, models, hardware revisions, firmware versions, releases, certificates, grid connection points, charging stations, parking spaces and maintainers the network has, stations and meters within what their models allow, no key of two parties; time zones of charging pools and their templates of a region of the IANA time zone database, as the bundled database writes them; charging tariff offers of an operator not overlapping, in the time zones of their EVSEs, and of an e-mobility provider not made to overlap by a change set of it (`offers.ts`); measurement public keys and their certificates as WWCP_POI3 checks them with BouncyCastle (`measurementPublicKey.ts`): DER, RSA, EC of the 84 named curves BouncyCastle knows, Ed25519, Ed448, X25519, X448, DSA, ML-DSA, ML-KEM, SLH-DSA, each certificate issued by the next one. Taken as given, where WWCP_POI3 checks them: points on curves over binary fields, explicit curve parameters, keys of Diffie-Hellman, ElGamal, GOST and DSTU |
| Effective members (9.2) | complete: EVSEs, charging stations, charging pools, charging tariffs, parking spaces, and energy meters (including those of grid connection points) |
| Proofs (8.4), attestations (8.5), offer proofs (14.7) | complete, with the manufacturers and models of the station and its meters, the transparency software releases and certificates of the meters; subject attestations do not count for a whole proof; whether a proof gives a child array of an entity completely, and its size also where it gives some or none (`givesCompletely`, `sizeOf`); offer proofs (`verifyChargingTariffOffers`, `POIClient.offers`) proving all covering and applicable charging tariff offers of the operator and of an optional e-mobility provider, precedence, and absence of withheld offers |
| Change sets (4) | `Add`, `Remove`, `UpdateProperty`, `RemoveProperty` of parties (charging station operators, e-mobility providers, grid and parking operators, charging station and energy meter manufacturers, transparency software manufacturers, conformity assessment bodies), the roaming network and its operator, of charging pools, stations, EVSEs, tariffs, templates and groups of charging station operators, energy meter templates and groups, models of manufacturers, transparency software releases and certificates, with their owners' signatures, quorum and proof of possession, and the properties a change set may change: not the version of a release, also not by removing it and adding it again; the `notifiedBodyNumber` and `notifiedFor` of a conformity assessment body by the roaming network operator only. The charging tariff offers of operators and providers, the groups of providers, the grid connection points of grid operators, the parking data of parking operators and the parking spaces of operators, owned by the party embedding them, a grid connection point by its maintainer. `AddElement`, `RemoveElement`, `ReplaceElement`, `UpdateElementProperty`, `RemoveElementProperty` of all of these, by their element path, as WWCP_POI3 applies them (`elements.ts`): as the change of the property of the entity their path starts with, owned and checked as that change, their old value compared with the element they address; keys and tree hash algorithms changed as a whole only. The properties of infrastructure a change set may change, as WWCP_POI3 names them. Preconditions as WWCP_POI3 checks them (`preconditions.ts`): the ETag an entity still has in the version a change set is applied to, over its representation as the roaming network embeds it, in JSON or CBOR, the entity found by its type and identification as its type compares it. A change is read as the C# implementation reads it, its texts and the segments of its element path, and refused as `Change N: …` in the words of its refusal, the same whether it is read or created; a change set is identified by its changes as the C# implementation writes them again: without the context of a change or of a segment, without an empty element path, its texts trimmed where it reads them trimmed. Stamped as WWCP_POI 12e993a stamps it (S5): the lastChange of the network, of what it changes, adds and embeds, and the created of what it adds without one, are its createdAt, or the lastChange of the version it is applied to where that is later, so that no lastChange goes back; its keys are checked at its createdAt. An old value no longer there is refused naming the value found, as its canonical JSON or `absent`, as the C# implementation names it. A new value not given as the content holds it is refused as the C# implementation refuses it (`TryHeldAsGiven`), after the party it changed is read again, naming what the content holds, or that it holds none. The party a change changed is read again right after the change, as the C# implementation reads it, and refused as `Change N: …` in its words, also where a later change would make it valid again; the groups, offers and payment options of charging station operators, the references and the identifications unique within the network are checked after the last change, as the C# implementation checks them there, in its words and order |
| Histories (5, 10, 11) | histories from snapshots, anchored in the trust anchor as a peer of WWCP_POI starts (10.5): a snapshot of a checkpoint by the checkpoint, signed as the roaming network operator, a snapshot of the head by its attestations, none without a trust anchor unless taken unanchored explicitly; its `effectiveLastChanges` read as WWCP_POI reads them, not taken, as the effective tree takes none (8.1); single-parent commits and deterministic three-way merges (5.3) including virtual merge bases with `@conflict` markers, element-by-element array merges, `Precondition` and `RevokedKey` conflicts, and quorum-anchored canonical head selection (`selectCanonicalHead`); checkpoints, their lines and signatures, signatures read as WWCP_POI reads them (texts trimmed, none empty), signed ones only with a verifier, checkpoints taken with the signatures that verify here, the others left out (S39), the roles they must be signed in (`requiredSignatureRoles`, `requiredCheckpointSignatureRoles`), a role of a commit only by a key its version lets sign in it (`keyMaySignIn`), the signatures of one key in one role counted once; proofs of commits, archive segments; epochs: their profiles, the final checkpoint, the genesis of the next epoch, its first checkpoint. No peer, no server |
| Price statements (12) | statements, chains, checkpoint trees and proofs in every epoch |
| Runtime status (12.5) | status updates, frames of the WebSocket, the runtime status of a snapshot. No WebSocket client: the app brings its own |
| QI-Digital documents (14.10) | companion profile (`concepts/QIDigital.md`, example A14): digital calibration certificates (`DCC`), digital certificates of conformity (`D-CoC`) of a model or of the quality system of a manufacturer, digital declarations of conformity (`DDoC`), read in the words of WWCP_POI and checked against a roaming network or an RNO-attested charging station proof (`?conformityAssessmentBodyIds=`) and as complete bundles (`qiDigitalBodyIds`, `parseQIDigitalDocument`, `verifyQIDigitalBundle`, `POIClient.qiDigital`). Their signature input is what WWCP_POI writes again of what it read, numbers without trailing zeros. Read and checked, not signed |
| EV Taler | phase 1 of WWCP_POI's concept of paying for charging with GNU Taler: the merchant of a charging station operator (`evTaler`), read and refused as WWCP_POI reads it, changed by a key that may sign `payments`; payment options an open set of names, none twice whatever its case; the payment option EVTaler of a charging pool or template only with a merchant, and of a charging pool as it is at runtime only with the authentication mode SecureDynamicQRCode (WWCP_POI 76d3653, decision D8), whose channels `BLE`, `Display` and `NFC` are read as WWCP_POI reads them; the EV Taler tariff of an EVSE and the exchanges in its currency, from the proof of its station (`evTalerTariffOf`, `evTalerExchangesAt`, `paymentOptionName`). Phase 2, as WWCP_POI c2d39e5 checks it (`src/evTaler`): the contract terms of the steps of a session (`EVTalerContractTerms`, version 0), their step in `extra.wwcp` (`EVTalerStep`), a `taler://pay` URI (`EVTalerPayURI`), checked against the proof of the station: the operator's merchant and exchanges, the EV Taler tariff of the EVSE (`evTalerTariff`), the price statement current when the session began, each step following the one before, from step 2 on the signed meter value at the start verified with a measurement key the proof gives by a transparency software passed in (`EVTalerMeterValueVerifier`; WWCP_POI reads no format of a meter), the amount of a step recalculated where the prices are of the simple profile (`EVTalerRates`), as System.Decimal calculates it (`NetDecimal`); the settlement statement (`EVTalerSettlement`), signed by the operator with a key for `payments`, refused without both signed meter values, its price recalculated. Phase 3, as WWCP_POI 62390ca takes it: where drivers ask the operator for offers (`offersURL` of its merchant), and what prices a session as the backend of an operator makes its steps (`evTalerSessionPrices`). Nothing here takes or makes a payment, nor signs a settlement |
| Web payment page | the URL where an EV driver pays ad hoc, without an e-mobility provider, and starts a session (`webPaymentURL`, WWCP_POI 848cc52), of a charging station operator, a charging pool, a charging station and their templates: read, written and refused as WWCP_POI reads it, taken by the members of a template without their own, changed by a key that may sign `payments`; a pool, a station or a template added with one, a pool by one of its stations as well, by a key that may sign `infrastructure` and `payments`. Not the URL in the dynamic QR code of a station, which is never part of the static data |

Whatever is not ported is refused with a `POIError` saying so, but for what the row of roaming networks names as not
yet ported: the library takes no other version the C# implementation refuses.
And whatever it calculated otherwise than the C# implementation would end in other ETags or identifications, and be
refused as well.


## Checking an entity received on its own

Pass the expected JSON-LD context from the consuming application. For example, for a charging pool

```ts
const [jsonTag, cborTag] = entityETags(
    parseJSON(poolText),
    'https://open.charging.cloud/contexts/wwcp/chargingPool',
);
```

`entityETags` hashes the embedded representation using SHA-256, excluding the outer
`@context` and `eTags`. Both fields are optional. A supplied context must match and supplied
tags must match the JSON and CBOR digests in that order. The function checks representation
integrity. The caller still verifies the entity schema and its inclusion in an authorized version.
Use `RoamingNetwork.parse` for the network itself, whose tags include the effective tree.

**Compatibility note for section 8.3.** Entity preconditions in change sets accept only
`json` and `cbor`. The legacy WWCP_POI3 reader also treated `effectiveTree` as a JSON
digest here. A producer using that spelling must regenerate and sign its change set with
the correct format. Network changes can still carry optional effective roots before and after.

## Local authorization and shared trust contexts

An app that lets its users import a trust anchor before they trust its keys does not hand that anchor to a verifier: a
verifier given a `TrustAnchor` trusts every identity key it pins. The app evaluates a `TrustContext` instead, from the
identity keys it trusts locally:

```ts
import { ChargingStationProof, RoamingNetworkOperator, TrustContext, verifyChargingStation } from '@open-charging-cloud/wwcp-poi';

// The key statement and the identity keys of the operator as the proof gives them: trusted only once evaluated.
const proof     = ChargingStationProof.parse(proofJSON);
const operator  = RoamingNetworkOperator.parse(proof.roamingNetwork['operator'], anchor.id);

if (operator.keyStatement !== undefined) {

    const result = TrustContext.evaluate(anchor, operator.keyStatement, {
        trustedIdentityKeyIds:  locallyAuthorizedKeyIds,
        otherIdentityKeys:      operator.identityKeys,
        at:                     Date.now()
    });

    // Show signatures, signers, quorum and validity apart. canTrustKeys allows importing
    // validly signed data even without a trusted quorum.
    if (result.context !== undefined) {
        const station = verifyChargingStation(result.context, proof, { evseId: 'DE*GEF*E1*1' });
    }

}
```

`TrustContext.evaluate` keeps of the holders of the trust anchor the identity keys the app trusts, and checks every
signature of the key statement and that its key was valid when the statement was signed, that the statement is valid at
`at`, that it names the holders of the trusted keys as the trust anchor does, and that trusted keys of as many holders
as the larger of both quorums signed it. Two trusted keys of one holder still count once. A context exists only when all
of that holds; `TrustContext.create` evaluates the same and throws otherwise.

The context binds what is verified with it to the roaming network, its operator and the signed content of the key
statement, which a statement embedded without its JSON-LD context gives as well. Another key statement, even one signed
genuinely, needs another evaluation: a context does not follow the keys of the operator to their successors by itself.
Other valid signatures, or the same in another order, do not change the content; every signature given whose key is
named or given and the trusted quorum are checked again. A signature by a key neither the statement names nor the
application gave, e.g. one of the statement before that left with this one, is passed over and counts for no holder.

`OperatorTrust.of` and `fromOperatorJSON`, `verifyVersion`, `verifyChargingStation`, `ChargingStationProof.verify` and
`verifyCheckpoint` take a context in place of a trust anchor. A context is evaluated for one time: `at` is that time or
left out, another time needs another context. Given a trust anchor, they verify as before, trusting every key it pins.
The other APIs taking a trust anchor, among them `verifyEvidence` and `POIClient`, take only one the app has authorized:
they are no way around its local policy.

The app keeps storing and showing its decisions, choosing keys and excluding them locally. It reads its current
decisions consistently and creates a context from them for every verification: a context is no authority to store, nor
to use again after a key was withdrawn or deleted or the policy changed, and does not see what changes after it was
created. The library needs no IndexedDB, localStorage, network, DOM, Node or anything of an app.

Removing a pinned key from the local roots removes the trust it started with. A key statement signed by the quorum may
still name it among its identity keys and so delegate to it: excluding a key locally is no global revocation or deny
list. Revocation and verified succession need policies of their own. Unknown imports, invalid evidence and expired data
never give an authorized context.


## Structured diagnostics and verification traces

Every `POIError` exposes a stable `reasonCode`. The original error text and the existing lower-case
`MeasurementKeyError.code` remain available. Pass a fresh `VerificationTrace` as the final argument to
collect nested decisions, including rejected candidates and the identities counted toward quorum.

```ts
import { check, VerificationTrace, verifyHistoricalMeterEvidence } from '@open-charging-cloud/wwcp-poi';

const trace = new VerificationTrace();
const result = check(() => verifyHistoricalMeterEvidence(context, evidence, request, policy, trace));
if (!result.ok) console.error(result.reasonCode);
const diagnostics = JSON.stringify(trace);
```

See the [trace reference and offline example](docs/verification-trace.md) for the supported functions,
decision semantics, privacy considerations and two reproducible runs with different revocation policies.

For a portable [verification report](docs/audit/verification-report.md), use `createVerificationReport`
with original input bytes and a local plan. Version 1 covers QI bundles, historical meter assignments
and A10 session evidence. It supports canonical JSON, deterministic Metrological CBOR and signed
COSE_Sign1. By default, keep the input files separately. Reproduce the decision offline with
`replayVerificationReport` and independently authorized pins.

## Resource limits and performance

Use one `VerificationBudget` around synchronous parsing and verification. Place `check` outside
the budget so a nested diagnostic cannot conceal an interruption.

```ts
import { check, parseJSONBytes, VerificationBudget, verifyHistoricalMeterEvidence } from '@open-charging-cloud/wwcp-poi';

const budget = new VerificationBudget({ limits: { maxHistoricalVersions: 8, maxMeasurementTimes: 100 } });
const result = check(() => budget.run(() =>
    verifyHistoricalMeterEvidence(context, parseJSONBytes(bytes), request, policy)
));
if (!result.ok && result.incomplete) console.error(result.reasonCode, budget.usage);
```

The [resource review guide](docs/resource-limits.md) lists the optional limits, scope, cancellation
semantics and cache boundaries. Run `npm run benchmark` for the offline composite fixture benchmark.

## Network validation and changes

The existing entry modules preserve the order of checks and expose the same functions.

| Entry | Where to follow a decision |
| --- | --- |
| [apply.ts](src/history/apply.ts) | [Ownership](src/history/changes/ownership.ts) is checked before mutation. [Merge replay](src/history/changes/merge.ts) and ordinary application share [per-change validation](src/history/changes/dispatch.ts). The changed party is read before comparing written values. [Operator checks](src/history/changes/finalize.ts) run after the last change. |
| [reading.ts](src/network/reading.ts) | The network reader defines party order. The [entity readers](src/network/reading/) validate individual objects, including meter groups, infrastructure, tariffs and accreditation. |
| [references.ts](src/network/references.ts) | The network constructor checks [models, certificates, locations and offers](src/network/references/) in protocol order. Nested checks share [lookup indexes](src/network/references/scope.ts) for one synchronous review. |

Run `npm run test:node -- tests/networkValidation.test.ts` to check the pinned merge results,
first refusal order and index lifetime across repeated checks.

## Tests

```bash
npm run verify
```

Run `npm run format` to apply the pinned Prettier configuration to TypeScript sources, examples,
tests and JavaScript tooling. The generated time zone and casing tables and frozen vectors are excluded.
`npm run format:check` checks formatting without writing files.

`verify` checks formatting and the audit documentation, reproduces the composite vectors, runs the type checks for Node and browser consumers,
checks ESLint rules shared with ChargyCore.TS, then runs `npm test` and rebuilds the package.
The test command runs the following steps.

- `npm run test:node`: the tests below, in Node;
- `npm run build` and `npm run test:bundle`: what `dist/` holds, as an app gets it: the bundle imports only the
  dependencies `package.json` names and neither `node:*` modules, `Buffer` nor `process`; an app imports it by the name
  of the package in plain Node and gets its declared types with TypeScript (`nodenext` and `bundler`); `npm pack`
  publishes nothing but `dist/` and the documents;
- `npm run test:browser`: a trust anchor, a commit, a station proof of ML-DSA attestations, a price and the evidence of
  a session, checked in Chromium (Vitest browser mode with Playwright; once: `npx playwright install chromium`).

For a focused review, run `npm run test:coverage:verifier`. The Node 26 CI job checks a separate
branch coverage minimum for each of 68 modules and three additional group minima. It publishes the HTML and JSON reports.
The [verification review guide](docs/verification-trace.md#reviewing-branches-and-refusals) links selected
decisions to negative tests, including the PTB XML calibration profile. Use `npm run test:coverage` for the full Node test suite.

GitHub Actions run the verification steps on every push and pull request (`.github/workflows/ci.yml`). Ubuntu tests
the minimum Node 24.11.0 and Node 26. Windows tests the latest Node 24 release. Every night (`.github/workflows/nightly.yml`) the same suite
runs again, and, informational, with the dependencies the lockfile does not pin, with the newest releases of
`@vanaheimr/cose`, `@vanaheimr/dcc` and `@vanaheimr/metrological-cbor`, and as `npm audit`. The C# implementation as it is today is checked
every night by [WWCPPOIConformanceTests](https://github.com/OpenChargingCloud/WWCPPOIConformanceTests): its nightly run
holds WWCP_POI master and this library to the same golden vectors, and runs the C# examples of WWCP_POI master anew,
checked with `examples/validate-examples.ts` of this repository, which turns red the day WWCP_POI moves on and this port
needs work.

The test vectors are in `tests/vectors`, vendored from
[WWCPPOIConformanceTests](https://github.com/OpenChargingCloud/WWCPPOIConformanceTests), where they are generated -
never edit them here, and its `VendoredCopiesTests` fail when these copies drift:

- `tests/vectors/poi-*.json`, the golden vectors: canonical JSON and CBOR, Base64 and Base45, the examples of section 6
  of the specification, station proofs of its example network signed with its keys against a trust anchor, the key
  statements of an operator one after the other, from identity keys trusted to the last of them, what to calculate of
  the documents of the run below, documents to refuse, the QI-Digital documents of example A14 of that run
  taken and refused as WWCP_POI checks them, small histories WWCPPOIConformanceTests signs itself, replayed step by
  step, the amounts of EV Taler (`poi-evtaler.json`: the rates of a charging tariff, what a step and a session cost),
  and session, meter and price publication verification (`poi-verifier.json`, `SPECIFICATION.md` sections 13 and 14)
  checked against the fixtures of ChargyWebApp below as WWCP_POI3 checks them (the format: the
  [README of the vectors](https://github.com/OpenChargingCloud/WWCPPOIConformanceTests/blob/master/test-vectors/README.md));
- `tests/vectors/csharp-9634070`, what one run of the C# examples A1 to A17 of WWCP_POI at commit `9634070` published
  (public data only; its output is `csharp-output.log` there): QA beginning with AlphaOrg alone, BetaOrg and GammaOrg
  joining (the revisions 0 to 2, each with its commit and the trust anchor of its time, and the key statements of OCC
  one after the other, `QA-keyStatements.json`), the EV Taler session of example A16 among it, and in
  `proofs/`, what `proofs/MakeProofs.cs.txt` made of the same history with the C# implementation: proofs of charging
  stations of epoch 2, the commits of epoch 2 up to the head, revision 11 after the EV Taler merchant of example A15 and
  Jena Paradies naming EV Taler with a secure dynamic QR code, and
  the ECDSA twin of a price statement;
- `tests/vectors/chargy-fc513cd`, the POI fixtures of ChargyWebApp at commit `fc513cd`, which `poi-verifier.json` names
  its documents in: histories, prices, publications, sessions and trust transitions;
- `tests/vectors/chargy`, what WWCPPOIConformanceTests makes of them itself, which `poi-verifier.json` names with
  `"documents": "chargy"`: in `POIPrices/`, the price evidence of sessions as ChargyWebApp made it, every signature
  deterministic.

- `tests/conformance.test.ts`: the golden vectors, as the C# implementation runs them in WWCPPOIConformanceTests.
- `tests/canonical.test.ts`, `tests/specification.test.ts`: the test vectors of Styx and of section 6 of the
  specification.
- `tests/exampleA1.test.ts`, `tests/examples.test.ts`: the examples A1 to A9, epoch 1, the manufacturers and the models
  they state among them.
- `tests/evidence.test.ts`: example A10, the evidence a driver's app keeps, and ECDSA twins of price statements.
- `tests/exampleA11.test.ts`: example A11, epoch 2, followed with the old trust anchor and joined with the new one.
- `tests/exampleA12.test.ts`: example A12, the runtime status and the commit pushed over the WebSocket.
- `tests/exampleA13.test.ts`: example A13, transparency software manufacturers, conformity assessment bodies, and who
  checks the meter.
- `tests/qidigital.test.ts`: example A14, the QI-Digital documents of a meter as WWCP_POI signed them, and others signed
  with the keys of section 6 of the specification, to change them at will.
- `tests/chargingStation.test.ts`, `tests/client.test.ts`: proofs of charging stations of epoch 2, as an app checks them.
- `tests/evTaler.test.ts`: EV Taler, phase 1 (WWCP_POI `ec3dace`): the merchant of a charging station operator and the
  exchanges it accepts, where drivers ask for offers (phase 3, WWCP_POI `62390ca`), the payment option `EVTaler` and the
  secure dynamic QR code it needs (WWCP_POI `76d3653`), keys that may sign `payments`, and the EV Taler tariff of an EVSE
  as an app reads it from the proof of its station.
- `tests/evTalerSessions.test.ts`: EV Taler, phase 2 (WWCP_POI `c2d39e5`): the steps of a session in their contract
  terms, checked against the station proof of example A15, the settlement statement, amounts as `System.Decimal`
  calculates them, and what prices a session (phase 3, WWCP_POI `62390ca`).
- `tests/webPaymentURL.test.ts`: the web payment page of a charging station operator, a pool, a station and their
  templates (WWCP_POI `848cc52`), signed by a key that may sign `payments`.
- `tests/replay.test.ts`: the whole history of `QA`, both epochs, commit by commit, with every checkpoint.
- `tests/snapshots.test.ts`: starting from a snapshot of the head or of a checkpoint, anchored in the trust anchor
  alone (10.5), and signatures without a verifier (O3).
- `tests/epochAlgorithms.test.ts`: the algorithms the first checkpoint of a later epoch takes (11.3).
- `tests/signatureRoles.test.ts`: the roles a commit is signed in (S24), a checkpoint taken with the signatures that
  verify (S39), how a signature is read, and what a proof gives of a child array (S29).
- `tests/lastChange.test.ts`: the `lastChange` of everything embedding a changed entity, which never goes back (S5).
- `tests/reading.test.ts`, `tests/references.test.ts`: `QA`, and `QA` with an entity of every kind
  (`tests/richNetwork.ts`), changed as WWCP_POI3 at 89d2e02 refuses them, in its words.
- `tests/operator.test.ts`, `tests/partyKeys.test.ts`: the roaming network and its operator, its key statement and the
  certificates of its signing keys, and the keys of the parties (D12), read as WWCP_POI3 reads them.
- `tests/writtenForm.test.ts`: the content as WWCP_POI writes it; what WWCP_POI3 takes and writes otherwise is refused.
- `tests/identifications.test.ts`, `tests/releaseIdentifications.test.ts`: identifications unique within the roaming
  network, and releases and certificates identified under their owners (S36).
- `tests/certificates.test.ts`, `tests/releasesAndBodies.test.ts`: certificates of conformity, a release keeping its
  version (S31), and what a conformity assessment body is notified for (S32).
- `tests/versionTexts.test.ts`: hardware revisions, firmware versions and serial numbers.
- `tests/chargingStationMeasurement.test.ts`: a charging station signing measurements itself, and the ISO 15118
  certificate of an EVSE.
- `tests/measurementPublicKey.test.ts`: measurement public keys and their certificates, as BouncyCastle makes them.
- `tests/offers.test.ts`, `tests/offerProofs.test.ts`: charging tariff offers of one owner, which must not overlap (9.4),
  and offer proofs of an EVSE verified against a trust anchor or trust context (8.4, 14.7).
- `tests/changeSet.test.ts`: change sets identified by their content, and a rebased one naming those it was rebased
  from.
- `tests/changeReading.test.ts`: a change read as WWCP_POI3 reads it, refused after "Change N: ", and the changes a
  change set is identified by.
- `tests/newValues.test.ts`, `tests/heldAsGiven.test.ts`, `tests/oldValues.test.ts`: new values given as the content
  holds them, and old values no longer there, refused naming what the content holds.
- `tests/readAgain.test.ts`: what a change set changes, read again right after each change.
- `tests/elementChanges.test.ts`, `tests/embeddedChanges.test.ts`: changes of one element by its element path, and of
  the entities a party embeds: charging tariff offers, groups of providers, grid connection points, parking data.
- `tests/infrastructureChanges.test.ts`: infrastructure named in every spelling its identification type considers
  equal, and who must sign its change.
- `tests/preconditions.test.ts`: the ETag an entity must still have when a change set is applied.
- `tests/ownership.test.ts`, `tests/certificateStatedBy.test.ts`: the roaming network operator signing in place of a
  party without signing keys (4.1), and who states a certificate.
- `tests/trustContext.test.ts`: local authorization and shared trust contexts, as above.
- `tests/measurementKeys.test.ts`, `tests/historicalMeasurements.test.ts`, `tests/sessionPrices.test.ts`,
  `tests/observedVersions.test.ts`, `tests/trustTransitions.test.ts`, `tests/pricePublication.test.ts`: the APIs of
  0.2.0 below, in the order of their sections; `tests/sessionPrices.test.ts` also the simple profile of gross rates.
- `tests/build/bundle.test.js`, `tests/browser/browser.test.ts`: the bundle and the browser, as above.

To check a run of your own of the C# examples, with its new keys:

```bash
npx tsx examples/validate-examples.ts D:\Coding\OpenChargingCloud\WWCP_POI\examples\csharp
```


## Shared trust and session verification (sections 13 and 14)

These APIs implement sections 13.2, 13.3 and 14 of `SPECIFICATION.md` (introduced in 0.2.0, previously in the
unpublished 0.1.2-dev.0 candidate). WWCP_POI3 has them as well (`WWCP_POI3/Verifier`), except for the local journal of
observed versions, which is the app's. They compose separate envelopes rather than changing the Evidence schema of
example A10. See [Migration](CHANGELOG.md#migration) before upgrading a consumer.

### Meter-key association

`verifyMeterKey(context, proof, { evseId, meterSerialNumber, keyFormat: 'spki-der', meterSource?, signatureMethod?, trustedCertificates?, allowEmptyTrustedCertificates?, requireCertificateChain? })`
re-verifies the original proof with a locally authorized `TrustContext`, deterministically selects the requested
measurement signer (`'evse-meter'` by default, `'station-meter'` for `chargingStation.energyMeters`, or
`'charging-station'` when the station signs measurements itself) and requires an exact serial match (plus optional
`signatureMethod` match, e.g. `'OCMF'` or `'EDL40'`). Multiple keys require an explicit `keyId`; it never searches
unrelated meters, falls back across sources or CPO/RNO party keys, or tries keys until one verifies.

An explicit `trustedCertificates: []` fails by default to catch accidental loss of configured pins.
Set `allowEmptyTrustedCertificates: true` to interpret an empty list like omitted pins under section 14.1.
This can yield `none` or `chain-verified`. Only a matching nonempty CA pin set can yield `ca-anchored`.
The opt-in preserves `requireCertificateChain` and all checks on nonempty pins. The same rules apply to
historical meter verification and `parseMeasurementPublicKey`.

`parseMeasurementPublicKey(value, 'spki-der' | 'cose-key', options?)` requires an explicit format: it supports COSE
`EC2` curves (`P-256`, `P-384`, `P-521`, `secp256k1`, `brainpoolP256r1`/`P320r1`/`P384r1`/`P512r1`), non-COSE metrology
prime curves in `'spki-der'` (`secp192r1`/`k1`, `secp224r1`/`k1`, Brainpool `t1`), `Ed25519`/`Ed448`, and
`ML-DSA-44`/`65`/`87`, checks SHA-256(SPKI) or the deterministic RFC 9679 COSE key thumbprint, validates DER X.509
`certificateChain`s (and optional caller-pinned CA roots), and produces canonical `COSE_Key` CBOR (or canonical
uncompressed `SubjectPublicKeyInfo` DER for non-COSE curves). It retains the original ID and its derivation scheme.
Unsupported algorithms, unverified chains and ambiguous associations fail explicitly rather than becoming trusted keys.

For an RFC 10073 meter, pass `keyFormat: 'spki-der'` and optionally pin the exact profile with
`keyAlgorithm` in either `verifyMeterKey` or `verifyHistoricalMeterEvidence`. The two Ed25519 profiles use
ML-DSA-44 or ML-DSA-65, the two P-384 profiles use ML-DSA-65 or ML-DSA-87, and Ed448 uses ML-DSA-87.
Both `key.id` and `key.canonicalId` are the SHA-256 of the entire DER SPKI, including its profile OID.
The key retains its Base64 DER value. Use `signatureMethod: 'OCMF'` for the format. ChargyCore verifies
both halves of each measurement signature with the returned binding. Two separately published keys do
not grant a composite authorization. See the [audit procedure](https://github.com/OpenChargingCloud/WWCP_POI.TS/blob/master/docs/composite-audit.md)
for `npm run vectors:check` and the optional `npm run test:chargy -- ../ChargyCore.TS`.

The result carries RN/RNO, EVSE, station, `meterSource`, meter, declared/matched `signatureMethods`, `certificateTrust`,
original/canonical key identity, commit/revision/root, KeyStatement digest, evaluation time and a conservative expiry
bounded by the counted attestations, their certified keys and any X.509 `certificateChain`. It is a current-snapshot
observation, not historical key-rotation/installation evidence or a permanent authorization token. Reconstruct local
authorization for each operation.

The portable public test vector `tests/vectors/meter-session.json` originates from ChargyWebApp commit 97da24d
(`tests/fixtures/POISession`); its source manifest is `meter-session-meta.json`. It contains public demonstration keys
only.


### Historical meter evidence

`parseHistoricalMeterEvidence` and `verifyHistoricalMeterEvidence(currentContext, value, request, policy?)` keep current
local authorization separate from historical validity. The request supplies the actual original reading times, EVSE,
meter serial and explicit key format. Expired historical statements and operational certificates are checked at those
times; each later checkpoint uses its own supplied operator and signature times. The output is an immutable per-time
binding for Core, not a serialized trust token.

The versioned `historicalMeterEvidence/v1` envelope (section 14.2) composes separate historical station proofs without
changing the Evidence schema of example A10. It contains `EVSEId` and `versions`, each with `chargingStationProof`, optional `commitProof`, and
optional `checkpoints` entries shaped as `{checkpoint, operator}`. Missing inclusion stays visible; malformed supplied
inclusion fails. Prices are not required just to verify a meter assignment. Only caller-authorized witnesses/revocations
count. `invalidFrom` compromise times apply to signature times or measurement-key use; ordinary expiry does not
retroactively invalidate a valid historical signature. An unauthorized current quorum still blocks all checks. Identity
succession not connected to today's authorized pins fails closed.

The claim is RNO attestation at the signed measurement times and optionally checkpoint inclusion. Independently
established actual time, sole/latest membership, complete owner-signed change replay and checkpoint continuity are not
inferred. A checkpoint obtained later does not prove it was public before charging. No full network archive is
downloaded. See the app's illustrated historical-session guide for integration.


`HistoricalTrustContext.create(anchor, savedReferenceStatement, {trustedIdentityKeyIds, otherIdentityKeys?, now?, clock?})`
authorizes historical checks from fresh caller-supplied local decisions. It verifies the saved reference at its own
signed time. Expiry today does not require a server or a newly issued statement. Historical operations check the
local clock on entry and before releasing a result. The interval includes `evaluatedAt` and excludes
`validUntil = evaluatedAt + 60_000` (milliseconds). A non-finite reading or a time before evaluation is rejected.
`now` sets the evaluation timestamp only. The operation clock defaults to `Date.now` and also supplies the evaluation
timestamp when `now` is omitted. For deterministic offline tests use `clock: () => fixtureTimeMs`, or pass the
clock as the fourth argument of `fromVerifiedAuthorities`. Production callers must control the clock independently
of submitted evidence. Recreate the context for each check and reread local authorization after async work.
A context cannot observe a local key withdrawal. Current `TrustContext` retains its existing evaluation semantics.


### Session-bound prices

`verifySessionPriceEvidence` verifies the attested station at the original start, CPO PriceStatements with existing
generic algorithms (including Ed25519 and ML-DSA), usage/validity, entity/tariff references, supplied chains and
explicit selection. `SessionPriceAgreement` binds the exact original start document SHA-256, meter/EVSE, time, tariff,
statement digest, mode and binding/profile in a CPO signature. This is a CPO assertion, not customer consent. Unknown
agreements never authorize themselves. The `chargy-gross-rates/v1` profile (section 14.4) fixes unconditional gross rates
at start: one element without restrictions, of an energy, a flat and a time component each once at most, energy and
time in a step size of at least one, a flat fee in none, as a FLAT price component has none - of a session paid ad hoc
(`adhoc`). The profile of contracts, `chargy-contract-gross-rates/v1`, fixes the same rates of a session started
through an e-mobility provider (`contract`): the price the CPO charges the provider. A charging mode of the other
profile is not established. What the provider charges its customer, variable bindings and unsupported restrictions stay
unproven.

For both `verifyHistoricalMeterEvidence` and `verifySessionPriceEvidence`, `requirePublication: true` or
`requiredWitnesses > 0` requires checkpoint inclusion for every selected version or the selected price.
Both throw `POIError` when this requirement cannot be established. For a diagnostic price report use
`assessSessionPriceEvidence` with the same arguments. It retains price selection and diagnostics when the
publication check fails. Malformed input, missing local authority and expired contexts can still throw.

Both meter and price results expose `checkpointPolicy` with `required`, `requiredWitnesses` and `satisfied`.
Optional missing publication satisfies this policy. Invalid or incomplete publication does not. This flag covers
checkpoint inclusion and its witness threshold only. Evaluate price applicability, agreement, independent
pre-start receipts (`publicationPolicy`) and customer consent separately.

Checkpoint authority is shared with historical meter verification. Price inclusion, `after` links/continuity, selected
statement identity and related checkpoint forks are checked separately. A later checkpoint never proves pre-start
publication, independent time or sole/latest offer. Original decimals are preserved. There is no P-256-only restriction
on CPO price/assignment signatures. See the app's price guide.


### A server giving an older price

A price statement without `validUntil` is valid until the next one, so a server that did not get the next one, or keeps
it back, gives the old one validly signed. A client that keeps the latest versions it saw finds that out:

```ts
import { LastSeenVersions, OutdatedAnswersError, POIClient } from '@open-charging-cloud/wwcp-poi';

const lastSeen = stored === undefined ? new LastSeenVersions() : LastSeenVersions.parse(stored);

try {
    const checked = await client.chargingStation({ evseId: 'DE*GEF*E1*1' }, { lastSeen });
    checked.outdatedAnswers;         // the servers passed over before this one: [{ source, description }]
} catch (e) {
    if (e instanceof OutdatedAnswersError) e.outdatedAnswers;   // no server gave anything newer
    else throw e;
}

stored = lastSeen.toText();          // keep it across a restart, where only this app writes
```

A server is passed over, and the next one of the trust anchor asked, where it gives an older version of the roaming
network than seen, an earlier price statement of the same pool, station or EVSE, another one in its place, or none while
the one seen is still valid. A version attested later than the one seen is taken, also with a lower revision: it is what
the operator says to be its version now. One `LastSeenVersions` serves all charging stations and roaming networks, also of
calls at the same time; only what verified is remembered, and it grows with the stations asked for. `forget(id)` drops what
was seen of a roaming network, e.g. where its operator says that what its servers give now is right.

It is the `LastSeenVersions` of WWCP_POI3 and reads its text. It is local state (13.5): what no server ever gave here is
not missed. Several servers need not agree; use `compareChargingStation` below where they should. Give it for what is asked
about now, not with an `at` in the past. `offers`, `qiDigital` and `statusStatements` do not use it.

### Locally observed versions

`compareObservedVersions` is a pure, shared policy for monotonic current selection and persistent authenticated
contradictions. Metadata projection helpers for station proofs, checkpoint positions/root revisions and PriceStatements
do not authenticate anything: call the usual role, quorum, subject and validity verifiers before recording them. The
caller owns durable storage and must compare and replace the state atomically. The app uses a separate IndexedDB journal
scoped to the exact local anchor policy and authenticated RN/RNO identity.

Current status compares each selected tip with its previously accepted head. A batch that moves a head returns
`advanced`. Otherwise a new head returns `first-seen` and an unchanged selection returns `matches`.
Historical observations and refused gaps never establish the comparison head.

Current selection rejects known rollbacks, unresolved forks, missing checkpoint, price or live predecessors, and
unverified epoch changes. Historical inspection allows older coordinates and never advances current heads. Authenticated
gaps and rejected conflicting originals remain negative knowledge. A rejected gap cannot advance its head by
resubmitting the same tip. Station snapshots permit revision jumps without claiming commit ancestry. The default capacity is
4096 points. Choose up to 65,536 with `emptyObservedVersions(capacity)`. The 128-conflict limit remains fixed.
Capacity exhaustion stops the operation without evicting history.

### Comparing multiple origins and saving the journal

```ts
import {
    POIClient, compactObservedVersions, emptyObservedVersions, restoreObservedVersions, trustPolicyId,
} from '@open-charging-cloud/wwcp-poi';

const client = new POIClient(anchor, {
    retainOriginalBytes: true,
    budget: { maxRequests: 12, maxTotalBytes: 32 * 1024 * 1024, limits: { maxVerificationTimeMs: 20_000 } },
});
const scope = trustPolicyId(client.trustAnchor);
const before = emptyObservedVersions(8192); // first use only
const result = await client.compareChargingStation({ evseId }, { at, before, minimumSources: 2 });
const archive = compactObservedVersions(result.state, scope);
// Persist originals by digest, then atomically replace the manifest and protected local pin.
// This in-memory round trip illustrates the lookup. On restart use the independent latest pin.
const restored = restoreObservedVersions(archive.manifest, scope, archive.sha256, id => archive.originals.get(id));
```

The client queries the configured origins in order, once per origin, under one anchor and evaluation time.
Redirects are refused for comparison. Custom fetch implementations must honor this policy. The client
compares station revisions and active entity prices, retaining supplied authenticated predecessors.
A proof remains an observation if its price request fails. An invalid station proof contributes no vote.
`compareSourceHeads` provides the same local selection rule for already authenticated, distinct sources.

| Status | Meaning |
| --- | --- |
| `agreed` | At least `minimumSources` (default 2) support all highest heads together. `selected` is the first such complete answer. |
| `insufficient` | Too few complete answers verified. |
| `divergent` | Enough complete answers verified, but too few contain all highest heads together. |
| `rejected` | The observation policy refused the batch. Inspect `issues` and retained conflicts. |

Save `state` even when selection fails. Only agreement advances current heads. A station or price
fork blocks selection regardless of vote count. Agreement cannot establish global freshness, prove
that all active prices were disclosed, or establish that endpoint operators are independent. The existing
`chargingStation` method still returns the first successful response.

Compaction replaces original text fields with SHA-256 references in a canonical local manifest.
Identical texts share storage across points, conflicts and transitions. Restoration checks the scope,
manifest pin and each original before returning the hydrated state. Protect the latest pin against
rollback and use compare-and-swap on concurrent updates. Never bootstrap from a server-supplied pin
or start a fresh journal on read failure. The archive retains the observation texts, which can be
pretty-printed projections. Keep downloaded wire bytes separately for offline verification.


### CPO envelope authority and compact trust succession

`verifyChargingDocumentKeys` re-verifies the original station/EVSE proof, exact CPO, document-time validity and the
explicit `chargeTransparencyRecords` usage (or an unrestricted party key). It returns normalized COSE material for the
shared Core envelope verifier; a price-only key does not authorize document signing. This is independent of the
P-256/OCMF meter pilot.

A transition names the policy it continues by `trustPolicyId(anchor)`: the SHA-256 of the canonical JSON of `{network,
holders, minConsensus, urls}`, the URLs as a WHATWG URL serializes them without trailing slashes, in their ordinal order,
as WWCP_POI3 calculates it. `TrustTransition` and `VerifiedTrustTransition` implement the compact delegation
certificate of section 13.3, signed by both old authorized and target identity holder quorums, binding exact policies, statements,
sources and predecessor. It is not History owner/change-set replay and does not misuse `followedBy`.
`applyVerifiedTrustTransition` preserves negative journal knowledge while adopting explicit policy delegation and exact
final-checkpoint/genesis/first-checkpoint epoch evidence. Unverified epoch jumps and quorum reductions fail closed.
`TrustContext.withEpoch` carries verified profiles into subsequent proof checks; historical contexts can carry a
reverified authority timeline. These objects are recreated from local decisions and original evidence, never serialized
green flags. See the app's illustrated trust-succession guide and genuine public fixtures.

### Independent price publication receipts

`parseWitnessPublicationPolicy` parses separately authorized organization, network, key and clock decisions. Parsing a
recommendation grants no trust. Pass the accepted policy as `publicationPolicy` to `verifySessionPriceEvidence`; its
optional `publicationReceipts` and `witnessCandidates` do not authorize themselves. `PricePublicationReceipt` signs a
versioned public-retrieval assertion for the exact selected price/EVSE/network/checkpoint and public source (section 14.6). The
key usage is `witnessPublications` (section 4.1); existing usage restrictions still apply.

The result `publicationBeforeStart: 'witnessed-before-signed-start'` requires the separate distinct-organization quorum,
valid original signatures and inclusion, and every counted latest signing bound (including locally accepted clock error)
strictly before the original signed start. Several keys/aliases of one approved organization count once; reused key
material cannot create another organization. Known RNO/CPO key material is excluded from independent witnessing. Actual
clock accuracy and organizational independence remain explicit caller trust assumptions. The physical charging start,
global latest/sole offer, customer consent and final billing are not independently proven. This is not an RFC 3161
implementation.

`tests/vectors/price-publication.json` contains public Ed25519/ML-DSA-65 vectors and negative timing, scope, signature
and duplicate-organization cases. The caller must reread current policy across asynchronous work and persist original
receipts, never serialized green verdicts. No production witness service is implied.

Publication receipts additionally bind `priceStatementSHA256` (the complete original CPO-signed object including its
signature value) and `tariffSHA256` (the exact selected tariff including its currency). The ordinary statement digest
excludes its signature value and cannot alone prove that a signed offer, rather than its draft, was retrieved.
`pricePublicationOfferHashes` computes these bindings consistently for generators and callers. Neither alternate
signature encodings nor changed tariff definitions reuse another original's receipt.

### Charging tariff offer proofs

`verifyChargingTariffOffers(basis, proof, { evseId, eMobilityProviderId?, at? })` (and `client.offers(evseId, { eMobilityProviderId?, at? })` against `GET …/EVSEs/{EVSE_Id}/offerProof`) implements section 14.7 of `SPECIFICATION.md`: it re-verifies the `proof/v1` envelope against a `TrustAnchor` or `TrustContext`, requires `chargingTariffOffers` of the operator and of a present requested provider to be complete, resolves strong operator group references and weak provider group references (including bounding-leaf absence proofs for non-existent providers), evaluates opening-time applicability in the pool's IANA time zone (defaulting to UTC), and resolves overlapping provider offers by `precedes` (`notBefore`, then ordinal `@id`), reporting `exhaustionStatus` and `sessionEligibility` explicitly as `'not-proven'`.

### Deterministic session cost calculation

`calculateChargingSessionCost({ periods, tariff?, priceStatementElements?, offer?, timeZone? })` (and `calculateChargingSessionCostFromJSON(json)`) implements section 14.8 of `SPECIFICATION.md` (`"wwcp-poi-tariff-calculation/v1"`): it slices session periods across offer windows (`notBefore`, `notAfter`, `openingTimes`), local dates/days/times (including DST transitions in the pool's IANA `timeZone`) and cumulative `minDuration`/`maxDuration` and `minEnergy`/`maxEnergy` thresholds, enforces metrological separability (refusing interpolated energy across a rate change without an intermediate meter reading), applies OCPI first-match per dimension, quantizes buckets by `stepSize` with `NetDecimal`, clamps `minPrice`/`maxPrice`, and rounds `totalExcludingVAT` and `totalIncludingVAT` half away from zero to the ISO 4217 minor unit.

### Customer consent receipts

`CustomerConsent`, `CustomerConsentReceipt`, `parseCustomerConsentPolicy`, `customerConsentHashes` and `verifyCustomerConsentReceipt` (plus optional `consentReceipt` in `sessionPriceEvidence/v1` and `consentPolicy` in `verifySessionPriceEvidence`) implement section 14.9 of `SPECIFICATION.md` (`customerConsent/v1` and `customerConsentReceipt/v1`): the driver's app signs the pre-start commercial hashes (`tariffSHA256`, `priceStatementDigest`/`priceStatementSHA256`, `offerSHA256`) and a short validity window (`<= 15 min`) with a single-session ephemeral `COSE_Key` (no `holder` or persistent customer identifier, disjoint from all RNO/CPO/EMSP keys), countersigned before `chargingStarted` by an authorized CPO or EMSP `priceStatements` signing key, yielding `'bilateral-receipt-verified'` (or `'driver-pinned-receipt-verified'` when matched against caller-held `CustomerConsentPolicy`).

### QI-Digital metrological documents and bundles

`qiDigitalBodyIds`, `parseQIDigitalDocument`, `verifyQIDigitalBundle` and `client.qiDigital` (with optional `conformityAssessmentBodyIds` on `client.chargingStation`) implement section 14.10 of `SPECIFICATION.md` and `concepts/QIDigital.md`: verifying `DigitalCertificateOfConformity`, `DigitalDeclarationOfConformity` and `DigitalCalibrationCertificate` documents and bundles offline against a `RoamingNetwork` or an RNO-attested `ChargingStationProof`.

### Operational status statements and availability verification

`StatusStatement`, `StatusStatementProof`, `verifyCheckpointStatusStatements`, `verifyStatusStatements`, `verifyStatusAvailability` and `client.statusStatements` implement sections 12.6 and 14.11 of `SPECIFICATION.md` (`statusStatement/v1` and `statusStatementProof/v1`): verifying CPO-signed operational `status`, optional `adminStatus`, privacy-preserving `reservation` commitments (`reservationId`, `expiresAt`, `eMobilityProviderId`, `holderCommitment`) and windowed AFIR / SLA availability (`upMs`, `downMs`, `unknownMs`, `availabilityBasisPoints`, `meetsTarget`) with optional witnessed checkpoint inclusion proofs, while keeping unsigned live WebSocket status pushes unchanged.

### General proofs of absence, archive redaction, post-quantum evidence records and epoch recovery

Use `verifyCheckpointEvidenceChain(authority, targets, chain, observations, policy)` for a
strict replay from sequence zero. It verifies the original checkpoints and every renewal
against the authority's evaluation instant, independent receipts and a versioned local
algorithm policy. Run `npm run example:long-term` for a SHA-384 to SHA-512 renewal and
`npm run test:generated` for reproducible generated tests. See the
[replay and testing guide](docs/audit/long-term-evidence.md) for the trust inputs and limits.

`History.keyStatements`, `verifyAbsenceProof`, `redactArchiveSegment`, `verifyArchiveSegment`, `CheckpointEvidenceRecord`, `verifyCheckpointEvidenceRecord`, `EpochRecovery` and `verifyEpochRecovery` implement sections 8.4, 8.6, 10.6 and 14.12–14.14 of `SPECIFICATION.md`: retaining RNO `keyStatements` across compactions and epoch handoffs, proving entity absence via bounding leaves in any sorted `effectiveTree` child array, verifying archived `priceStatements`/`statusStatements` and GDPR-redacted archive segments (`prunedRoamingNetwork` + `redacted` commit stubs + the digests of erased statements), re-attesting historical checkpoints under `sha384`/`sha512` and post-quantum `ML-DSA` signatures (`checkpointEvidenceRecord/v1`), and validating witness-anchored emergency epoch recovery ceremonies (`epochRecovery/v1`) without silent auto-trust.

`verifyArchiveSegment(segment, checkpoints)` checks integrity relative to supplied checkpoints. It retains the C#
batch counts even when a checkpoint is absent. `priceCoverage` and `statusCoverage` count supplied, parsed and
integrity-verified batches. `authorityVerified` is always zero in this low-level API. `missingCheckpointIds` lists
distinct missing roots and `uncoveredCommitIds` identifies commits without coverage, including the base.

Use `verifyTrustedArchiveSegment(context, segment, [{ checkpoint, operator }], { witnesses, requiredWitnesses, revocations })`
for a mandatory authenticated checkpoint line. Supply every checkpoint with its operator evidence. Local trust,
witnesses and revocations come from the caller. The verifier checks the RNO quorum, witness threshold, network,
epoch, checkpoint links and heads, commit coverage and the roots of all supplied price and status batches.
For segments starting after revision zero, include the preceding checkpoint whose signed head authenticates the
base. Its earlier tree falls outside the segment and is excluded from `verifiedCheckpointIds`.
`authorities` reports the counted holders and witnesses for each checkpoint. Here `authorityVerified` counts batches
covered by those checkpoints. Individual CPO signatures, completeness of the supplied batch set, price applicability
and replay of owner-authorized changes remain separate checks.


## Publishing

Version 0.9.0 is available on npm; 0.10.0 is prepared, and the commands below are for it. For a later release, choose a new
version and replace the version, tag and archive names below; published versions are immutable. Update package.json,
package-lock.json and the release notes, then validate the source and inspect the package before approving a release:

```bash
npm ci
npx playwright install chromium
npm run verify
npm run examples
npm audit --omit=dev
npm audit
npm audit signatures
npm pack --dry-run
npm pack
```

After release approval, finalize this README and the changelog with the actual release status and date, rebuild and
check the final archive. Commit the reviewed release files, then tag and push that exact commit to each configured
remote:

```bash
git tag -s v0.10.0 -m "v0.10.0"
git push origin master v0.10.0
git push git1 master v0.10.0
git push git2 master v0.10.0
```

Publish the inspected archive only after that separate approval:

```bash
npm login
npm whoami
npm publish ./open-charging-cloud-wwcp-poi-0.10.0.tgz --access public
```

After publication, consumers on `^0.9.0` must select `@open-charging-cloud/wwcp-poi@^0.10.0` explicitly, refresh
their lockfile and verify a clean install.


## License

[GNU Affero General Public License v3.0](LICENSE), as WWCP_POI.

Copyright 2014-2026 GraphDefined GmbH
