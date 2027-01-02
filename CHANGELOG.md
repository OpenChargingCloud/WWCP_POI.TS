# Changelog

## Unreleased

QI-Digital certificates and the selection of the target of a bundle are read as the types of WWCP_POI3 read them (D113 and
D115 to D118 of WWCPPOIConformanceTests).

- `verifyQIDigitalBundle` compares `evseId` and `chargingStationOperatorId` as their types do (D116): `DEGEF*E2*1` and
  `DEGEFE21` select `DE*GEF*E2*1`, and `DEGEF` is `DE*GEF`. 0.11.0 did not find them. An EVSE whose `E` is lower case,
  `de*gef*e2*1`, is refused: "Invalid EVSE identification 'de*gef*e2*1'!". 0.11.0 took it. With a trust anchor and a station
  proof the charging station and the EVSE are still to be given as the proof writes them.
- `verifyQIDigitalBundle` refuses a `chargingStationId` with a `chargingStationOperatorId` it is not of (D117): "The
  charging station 'DE*GEF*S2' is unknown in the roaming network 'QA'!". 0.11.0 passed the operator over. With a verified
  station or a station proof it is passed over still.
- `verifyQIDigitalBundle` refuses a `chargingStationOperatorId` that is no identification of an operator, e.g. `GEF`, against a
  roaming network before anything is looked for, also where nothing else selects a target (D118): "Invalid charging station
  operator identification 'GEF'!". 0.11.0 passed it over, or with an EVSE said that the EVSE is unknown.
- `DigitalCertificateOfConformity.parse` refuses a `documentURL` whose host or port is none, e.g. a host with a space or an
  empty label, or the port 65536 (D115). 0.11.0 took them. Only `http` and `https` are taken, as before.
- The quality system of a manufacturer whose scope names a category such as `constructor` or `toString` is taken like one of
  any other unknown category (D113). 0.11.0 refused it.
- A charging station identification of a country there is none of, e.g. `XX*GEF*S2`, is refused as invalid where QI-Digital
  documents and the selection of a bundle name one. 0.11.0 refused it later, as unknown.

## 0.11.0 (2027-01-02)

Keys, key statements, certificates and trust transitions read as strictly as SPECIFICATION.md of WWCP_POI `1083bac` requires:
more of what a version is refused for, a proof, a customer consent and a transition are refused for as well. The vectors of
WWCPPOIConformanceTests `cdc4e95` hold, none of them marking this library as deviating. See [Migration](#migration) before
upgrading: **a trust transition whose target operator is not written as a version holds it must be signed again.**

- `VerifiedTrustTransition.verify` refuses an epoch change whose first checkpoint names another roaming network than the
  basis, as 13.3 requires since WWCP_POI `a5da46b`: "The next epoch must start from the exact deterministic genesis and
  final checkpoint" (D102 of WWCPPOIConformanceTests). 0.10.0 took it where the operator had signed the checkpoint and both
  quorums the transition.
- `verifyCustomerConsentReceipt` reports `null` given instead of a receipt as `invalid`, "Customer consent receipt must be a
  JSON object!", and so does a session price evidence whose `consentReceipt` is `null` (14.9, D103). 0.10.0 reported it as
  `not-proven`, as if no receipt were given. Leave the receipt out, or give `undefined`, where there is none.
- `verifyCustomerConsentReceipt` refuses the `provider` given for the keys the content of a roaming network is refused for
  (4.1, and 14.9 since WWCP_POI `63d8132`), in the words of WWCP_POI3 (D104): a key that is both a signing and an identity
  key, an identity key naming `usages`, a signing key naming `calibrationCertificates`, an unknown property of a key, and
  `signingKeys` or `identityKeys` given as `null`. 0.10.0 took them. A key given twice and keys that are no array it refused
  already, in other words. A provider without `identityKeys` is taken as before, and `providerSigningKeys` are not concerned.
- `KeyStatement.parse` reads a key statement as strictly as the content of a version. 0.10.0 took these, where they were
  signed so; only who follows the key statements of a server by themselves could meet one:
  - A `roamingNetworkId` or `roamingNetworkOperatorId` that is empty (D106) or has white space around it (D108), which 0.10.0
    trimmed: "Invalid 'roaming network identification'!" and "Invalid 'roaming network operator identification'!".
  - An identity key naming an unknown property or `usages`, which are of signing keys (D108): "Invalid key in the
    identityKeys of a key statement!".
- `KeyStatement.verifyChain` follows a key statement whose roaming network or operator is written in other letters than that of
  the one before, e.g. `RN1` after `rn1`: they are the same without case, as a version compares them (D110). 0.10.0 refused it.
- `SigningKeyCertificate.parse` reads a certificate as it was signed (8.6, D111), and one that is not refuses the whole proof:
  a `signingKey` naming an unknown property, "A signing key certificate requires the signingKey it certifies!", and a
  `roamingNetworkOperatorId` that is empty or has white space around it, "Invalid 'roaming network operator identification'!".
  0.10.0 took them, or counted the certificate for nothing. The same words refuse it now in a version and in a trust
  transition, whose operators 0.10.0 took with such a `signingKey`.
- A proof is refused whose roaming network operator gives an identity key naming an unknown property, as a version with it is:
  "The public key '…' must not name the property '…'!" (D107). 0.10.0 left the property out of account.
- A proof is refused whose roaming network operator names `signingKeys`, whatever they are, as 4.1 requires of every reader and
  a version with it is: "The signing keys of a roaming network operator are those of its signingKeyCertificates!"
  (D109). 0.10.0 left them out of account: it trusted none of them, and took the proof.
- `VerifiedTrustTransition.verify` refuses a transition whose previous or target operator is not written as a version holds it
  (13.3, D112), e.g. "'toOperator.signingKeyCertificates' is not written as the content holds it: its elements are in the
  order the content holds them in!": `identityKeys` or `signingKeyCertificates` out of the order of their `@id`s, a
  property POI does not know, and a JSON-LD context of its own. **Sign a transition again whose target operator is written
  otherwise:** 0.10.0 took it. The policy transition of `tests/vectors/trust-transitions.json` was one, and is signed again.
- The audit package pins `SPECIFICATION.md` of WWCP_POI `1083bac` instead of `6eb8473`. 0.10.0 did already what these of its
  sections require beyond that:
  - 8.6: a key statement naming an unknown property, or its identity keys out of their order, is refused, and so is a proof
    whose operator gives an identity key twice.
  - 12.3 and 12.6: a proof of a price or status statement signed after its checkpoint is refused.
  - 13.3: `checkpoints` of a trust transition are an array or absent.
  - 14.4: energy and time in steps beyond 2^53 - 1 match no gross-rate profile.
- The vectors of WWCPPOIConformanceTests `cdc4e95`, none of them marking this library as deviating: 237 trust anchors by
  themselves (8.6), and more of station and offer proofs, key statements, status statements, absence proofs, archive segments,
  evidence records, epoch recoveries, tariffs, contract terms and settlements of EV Taler, and of `poi-verifier.json` the
  prices of sessions, trust transitions, publication policies and receipts, and customer consents. What a price or a consent
  that does not hold is said to fail for, and the statements left after a redaction, are compared as well.

### Migration

- **Trust transitions:** write both operators as a version holds them, `identityKeys` and `signingKeyCertificates` in the
  order of their `@id`s, without a property POI does not know and without a JSON-LD context of their own, and let both
  quorums sign again where the target operator was written otherwise. An epoch change must name the roaming network of its
  basis in its first checkpoint.
- **Proofs and key statements** are refused that name unknown properties of an identity key or of the `signingKey` of a
  certificate, `signingKeys` of the roaming network operator, or an identification that is empty or has white space around
  it. Check what your servers publish before upgrading.
- **Customer consents:** leave the receipt out, or give `undefined`, where there is none. `null` is `invalid` now, where
  0.10.0 reported `not-proven`. A `provider` is refused for the keys a version is refused for.
- **Verification reports** name 0.11.0 as their software. A report of 0.10.0 is not replayed exactly any more: confirm it with
  `replayVerificationReport(…, { match: 'findings' })`.
- No export of 0.10.0 is removed or added, and the dependencies and the minimum runtime, Node.js 24.11, are those of
  0.10.0. A range of `^0.10.0` does not take 0.11.0.

## 0.10.0 (2027-01-01)

Archive segments erased as SPECIFICATION.md of WWCP_POI `6eb8473` requires: all below what is erased, in the commits and in
the price and status statements as well. **Redact segments redacted with 0.9.0 again:** they may still show what was to be
erased. An HTTP client that recognizes outdated answers and asks the next server where one does not answer; trust anchors and
the `urls` of roaming networks taken only as every verifier reads them; head selections, histories, absence proofs, tariffs
and publications checked as WWCP_POI3 checks them. The vectors of WWCPPOIConformanceTests `96835ab` hold. See
[Migration](#migration) before upgrading: some trust anchors, roaming networks and evidences 0.9.0 took are refused.

- `POIClient.chargingStation` takes `lastSeen`, the latest versions its caller saw (`LastSeenVersions`, as WWCP_POI3
  `b53b0b4` has them for its proof client), and passes over a server giving an older version of the roaming network than
  seen, an earlier price statement, another one in its place, or none while the one seen is still valid. A price statement
  without `validUntil` is valid until the next one, so a server keeping the next one back went unnoticed. The servers passed
  over are named in `outdatedAnswers`; where no other one is left, an `OutdatedAnswersError`, a `POIError`, names them.
  `toText()` and `LastSeenVersions.parse` keep what was seen across a restart. Without `lastSeen` nothing changes.
- A change that needs a signature names everyone who may sign it, in the order and words of WWCP_POI3 (`TryCheckOwners`,
  4.1): the identity keys of a party and those of the roaming network operator recovering it, where 0.9.0 named one kind
  of key of the party alone; "that may sign …" on each of several signing keys where one signed that may not sign the
  change; and "a signing key of the roaming network operator, of which this roaming network has none!" where 0.9.0 said
  "the roaming network has no roaming network operator!".
- The holders of the roaming network operator are counted together over all kinds of its keys that may sign one change, as
  WWCP_POI3 counts them and 4.1 (Quorum) allows. 0.9.0 counted each kind for itself, and refused the change of the
  `maintainedBy` of a grid connection point whose grid operator has no signing keys where one of two holders signed with a
  signing key and the other with an identity key. Such a change set is taken now. One holder signing with several keys
  still counts once.
- `selectCanonicalHead` and `History` follow WWCP_POI3 where they did not (D43 to D46 and D48 of
  WWCPPOIConformanceTests). Head selections may choose another head than 0.9.0, or refuse what it took:
  - The signatures of a commit given again count for the quorum (5.3). 0.9.0 passed over them without a word, and chose a
    conflicting branch of a higher revision although the quorum had signed for the other one.
  - A checkpoint given again brings its further signatures (10.2) to `selectCanonicalHead` and `History.takeCheckpoint`,
    which refused it ("is taken already!"). `History` adds those that verify, its `verifyCheckpoint` seeing them with
    those held, and checks the price and status statements given with it.
  - `selectCanonicalHead` refuses a checkpoint whose commit is not given, or does not follow the commit of the checkpoint
    before (10.1), one signed in an algorithm its epoch does not accept, and the first one of an epoch naming another final
    checkpoint of the epoch before than its root.
  - It reads its root as a history reads its snapshot: `effectiveLastChanges`, the epoch before with its profiles and ETags,
    and the signature algorithms of its commit.
  - Both refuse a snapshot whose epoch before is not the one just before (11.3).
- `History.takeCheckpoint` takes a final checkpoint whose commit is not the head here, as the specification says since
  WWCP_POI `9826377` (11.2) and WWCP_POI3 does (D49): commits the roaming network operator did not have when it closed the
  epoch stay behind there, and the next epoch starts without them and their key statements.
- The audit package pins `SPECIFICATION.md` of WWCP_POI `6eb8473` instead of `9634070`. What its 2, 8.6, 10.6, 13.4 and 14.6
  say anew of the URLs of trust anchors and roaming networks, of erased statements and of publication identifiers is
  below. Its 11.2 and 11.3 state the rules of D49 and D50, its 13.3 and 14.6 those of the normalized and of the public URLs,
  its 14.8 those of the range of a price, of the validity of a tariff and of equal limits of power or current, which are as
  this library applied them.
- `History.fromSnapshot` takes a snapshot of the genesis of a later epoch that names no `epoch`, with the epoch and the
  profiles its genesis names, as WWCP_POI3 and `selectCanonicalHead` take it (D50). It was refused.
- **`POIClient`** and `POIClient.trustList` share the time of a call among their servers, as WWCP_POI3 does since
  `b53b0b4`: each one asked gets an equal share of what is left of `maxVerificationTimeMs`, the last one all of it. With the
  defaults of 0.9.0 a first server that did not answer used up the 30 s, and the next one was never asked. Of three servers
  the first one has 10 s now, whatever its `timeout`; raise `budget.limits.maxVerificationTimeMs` to wait longer.
  `compareChargingStation` counts a silent server among its `failures` and still compares the others.
- Refused as WWCP_POI3 refuses it (D52, D54 and D55 of WWCPPOIConformanceTests), where 0.9.0 took it:
  - a key in a trust list with a property POI does not know, "A key in a trust list is not in canonical POI written form!"
    (13.4);
  - a public HTTPS URL (14.6) that is none as it is written and that `URL` repairs: `https:/host`, backslashes for slashes,
    a backslash in its path or query (D61), a tab or line feed within, a percent-encoded or empty part of the host, an
    empty fragment; and a host refused without a dot at its end, `localhost.`, `*.local.` or `*.localhost.`. This
    concerns trust lists, curator anchors, witness publication policies, publication receipts and the new anchor of an
    epoch recovery. The two reasons end with "!" as those of WWCP_POI3 do, and an IPv6 address, a host whose last label is
    a number and an invalid port are refused as "Publication sources require a public DNS hostname!", the latter two
    where `publicPublicationURL` threw the `TypeError` of `URL`;
  - historical meter evidence giving a `commitProof` that is no JSON object, also in a version no measurement is of (14.2).
- `trustPolicyId` hashes a URL of a trust anchor that has a backslash in its path, or that `URL` does not take, such as
  `https://1.2.3.4.5/RNs/QA`, as it is written, as WWCP_POI3 does. 0.9.0 hashed the first one with "/" for the backslash and
  threw the `TypeError` of `URL` for the second one. All other policy ids and the fingerprints of curators are unchanged:
  they are of the URLs as the WHATWG URL standard serializes them, which 13.3 and 13.4 state since WWCP_POI `5fdeb29`.
  A trust anchor takes neither of the two any more, see below.
- `calculateChargingSessionCost` and `calculateChargingSessionCostFromJSON` refuse a session whose numbers are in the range of
  a decimal, but not what is calculated of them, with a `POIError`, "The cost of the charging session exceeds the range it
  can be calculated in!", as WWCP_POI3 `d063004` does and 14.8 requires. 0.9.0 threw a `RangeError`. `EVTalerRates.of` gives
  "a price component is beyond the range of a decimal" as its reason where it threw one, so the contract terms of such a
  tariff are verified, their amount not recalculated.
- `calculateChargingSessionCost` and `calculateChargingSessionCostFromJSON` ask the validity of a tariff of the beginning of
  the session, its first period, a reservation included, as WWCP_POI3 `49f2971` does and 14.8 says since then (D62): a session
  begun within the validity is priced whole. 0.9.0 asked it of each slice, and refused such a session where a later period
  or slice began at the `validUntil` or after it. Refused now, where 0.9.0 took it, is a session begun before the `validFrom`
  under an offer with prices of its own that ends before the session does, the tariff becoming valid in between. The reasons
  name period 0 and the beginning of the session.
- A `startDate` or `endDate` of a tariff element is compared with a local date after 9999-12-31, as it is one in
  Europe/Berlin from 23:00 UTC of that day on, as a day and not as a text, by which 10000-01-01 came before all others.
- A tariff element applies only below its `maxDuration` and `maxEnergy`, as 14.8 says (D63): one limited to 0, `minDuration`
  and `maxDuration` 0 or `minEnergy` and `maxEnergy` 0, never applies. 0.9.0 applied it to a period without duration or
  energy.
- **`TrustAnchor`** refuses a URL whose host is not written in ASCII, or is percent-encoded, in each of its forms, as WWCP_POI3
  `4f842c8` does and 8.6 requires since then (D64): "The host of the URL '…' of a trust anchor must be written in ASCII, an
  internationalized one in Punycode, 'xn--…'!". A trust anchor naming `https://bücher.example/RNs/rn1` names
  `https://xn--bcher-kva.example/RNs/rn1` instead.
- **`TrustAnchor.fromJSON`** refuses `"minConsensus": null` (D66), as WWCP_POI3 and the CBOR form do: "The minConsensus of a
  trust anchor must be a whole number from 1 to 255!". 0.9.0 read it as 1. Where it is not given, it is 1 as before.
- **`TrustAnchor`** refuses a broken percent-encoding, or one of no UTF-8, with a `POIError` (D70), where 0.9.0 threw a
  `URIError`: `~/RNs/rn%1` as a URL that is not the one of a roaming network, one in the `keys` of its URL form as naming no
  identity key, and one in its `alsoAt` as "A further URL of a trust anchor, '…', is no URL!".
- **`verifyAbsenceProof`** and `verifyAbsenceProofAgainstETag` refuse a proof whose path goes through a child array that names
  an entity twice or is not in strict ordinal order, given completely or partially, as WWCP_POI3 and 14.12 do (D72): with a
  charging station given twice, 0.9.0 took an EVSE of the second one as proven absent by the first one. This needs a root
  that the roaming network operator or its checkpoint vouches for. A partial array that gives only one of the two says
  nothing of the other. A child array given completely as an empty one proves absence, as 14.12 says (D71), where 0.9.0
  refused it.
- **`verifyArchiveSegment`** and `verifyTrustedArchiveSegment` read the `hashAlgorithm` left out of a redacted base as the one
  of the first `effectiveTree` ETag of its commit, as 10.6 says (D75), where 0.9.0 refused it, and refuse
  `checkpointPriceStatements` and `checkpointStatusStatements` given as an empty array (D76), as WWCP_POI3 does:
  "checkpointPriceStatements must be a non-empty array when present!". `ArchiveSegment.parse` refuses the latter as well.
- **`redactArchiveSegment`** erases all below its targets in the commits as well, as it does in the base (D82): a commit is
  redacted where it touches an entity that is a target or below one, at any depth, before the commit or after it, also where
  its change names no parent or an earlier commit of the segment added the entity. 0.9.0 redacted a commit only where a change
  names the target itself or holds its `@id`, so that erasing a charging pool left its charging stations and EVSEs to be read
  in the commits: redact segments redacted with it again. Where a segment no longer says what embeds an entity, e.g. as its
  base is redacted already, the entity is taken as below every target that can embed it. The marker of a commit names the
  target.
- **`redactArchiveSegment`** erases the archived price and status statements of what is erased as well, as WWCP_POI3 `f8325c9`
  does and 10.6 requires since then (D88): of the statement of an entity that was a target or below one in any version of the
  segment, or may have been where the segment does not say, its digest stays at its place in the batch,
  `{ "digest": "…", "redacted": { "erasedAt": "…", "entities": […] } }`. 0.9.0 left the statements, and with them when a private
  charging station was in use: redact segments redacted with it again. Such a batch is given in the order of the tree of its
  checkpoint, whose root still proves the other statements. A digest is no anonymous rest: a status statement holds little
  that can not be guessed. The `effectiveLastChanges` of what is erased are left out of the base, a target written in
  another spelling, `DEGEFS1` for `DE*GEF*S1`, is erased from the base as well, not from the commits alone, and a commit
  names every target it touches.
- **`verifyArchiveSegment`** and `verifyTrustedArchiveSegment` read such erased statements, which 0.9.0 refused: with a digest of
  64 lowercase hexadecimal digits, the others in the order of the tree, none named twice, and only where the checkpoint of
  the batch is given and its root proves them. They refuse a checkpoint given twice (D81), "The checkpoint '…' is given more
  than once!"; 0.9.0 took one of a commit the segment does not hold, and refused one of the segment in other words.
- **Publication identifiers** (13.4, 14.6), and what else is read as they are, are refused with a control character from U+007F
  to U+009F, which 0.9.0 took (D89): the `issuerId` of a trust list and its curator anchor, the `id` and `organization` of a
  witness, the identifiers of publication receipts and customer consents, the roaming network and the signer of an evidence
  record, and the roaming network, the witnesses and the reason of an epoch recovery.
- **`redactArchiveSegment`** redacts a base that is redacted already, `prunedRoamingNetwork`, further (D83): 0.9.0 left it as it
  was without a word, so that what was to be erased next could still be read in it. Its root stays the `effectiveTree` ETag
  of its commit.
- **`redactArchiveSegment`** refuses to erase the roaming network or its operator, as WWCP_POI3 `95731e9` does and 10.6 requires
  since then (D97): "The RoamingNetwork 'rn1' can not be erased from an archive segment, as its base is verified with it!"
  0.9.0 gave the segment back as redacted, with both still to be read in its base. It also refuses a base naming a property
  no snapshot has, "An archive segment base must not name the property '…'!", which `verifyArchiveSegment` always refused and
  0.9.0 left in the redacted segment.
- **Checkpoint evidence records** (14.13) naming a checkpoint twice are refused when they are read (D98), "Checkpoint evidence
  entries must name every checkpoint once!", whatever the `sequence`s of the entries, as WWCP_POI3 `6eb8473` refuses them.
  0.9.0 took such a record and compared the checkpoint with the last of its entries, so that one that must be wrong went
  unnoticed.
- **`TrustAnchor`** takes only URLs written as every verifier reads them, as WWCP_POI3 `94d02a9` does and 8.6 requires since then:
  with a valid host and, if any, a port from 1 to 65535 without leading zeros ("The URL '…' of a trust anchor must name a
  valid host and, if any, a port from 1 to 65535!"), and without white space, control characters or a backslash ("… must not
  contain white space, control characters or a backslash!"). 0.9.0 took `a..org`, the port 99999, an IPv6 address with a zone
  and a backslash. A URL without a scheme is none, a roaming network with white space around its name neither, its `@id`
  and the names in its URLs are compared as written, and a QR code of CBOR that is not deterministic is refused with
  "The QR code of a trust anchor is no deterministic CBOR: …".
- **`TrustAnchor`** refuses a URL with user information, "The URL '…' of a trust anchor must not name user information!", as the
  `urls` of a roaming network are refused (D87): `https://hub.example@evil.example/RNs/rn1` asks `evil.example`, and whoever
  reads it takes `hub.example` for the server asked. 0.9.0 took it.
- **`TrustAnchor`** and the `urls` of **`RoamingNetwork.parse`** refuse a host whose last label is a number, decimal or
  hexadecimal after `0x`, and which is no IPv4 address of four decimal numbers from 0 to 255 without leading zeros (D90), "…
  must name a valid host and, if any, a port from 1 to 65535!": `256.1.1.1`, `192.0.2.01`, `3221225985`, `mirror.1`. Of
  `192.0.2.010` a browser asks `192.0.2.8`, others `192.0.2.10`. 0.9.0 took them. The URLs of EV Taler are read as before.
  So they refuse a last label of `0x` alone, `mirror.0x`, which the WHATWG URL standard reads as 0, and an IPv6 address whose
  IPv4 address at its end has leading zeros or is not the only one, `[::ffff:192.0.2.01]` and `[1.2.3.4::1.2.3.4]`, as
  WWCP_POI3 `464e0a1` does (D100); `[::ffff:192.0.2.1]` is taken.
- **`RoamingNetwork.parse`** refuses `urls` its trust anchor would not take, in the same words "of the roaming network '…'", and
  URLs naming the roaming network in another case (2): `https://alpha.example/RNs/qa` is no URL of `QA` any more. A broken
  percent-encoding names no roaming network. A version naming such URLs, which 0.9.0 took, is refused.
- **`EVTalerContractTerms.parse`** refuses a time after the year 9999 and an auto refund longer than WWCP_POI3 can hold, as
  WWCP_POI3 `94d02a9` does: "The 'timestamp' of contract terms is a time after the year 9999!" and "The auto refund of
  contract terms is longer than a time can be!".
- Prices of EV Taler that a decimal does not hold are refused as WWCP_POI3 `a275078` refuses them (D65), where 0.9.0 threw a
  `RangeError`: `EVTalerRates.stepPrice` returns "The price of what a step covers, …, exceeds the range it can be calculated
  in!" as its reason, `EVTalerContractTerms.verify` refuses the step with it, also where only the flat fee takes it out of
  the range, and `EVTalerRates.sessionPrice` and `EVTalerSettlement.verify` throw a `POIError`, "The price of the session
  exceeds the range it can be calculated in!". Orders of a settlement statement whose sum, and signed meter values whose
  difference no decimal holds, are refused in the words for a wrong sum and a wrong energy.
- The dependencies are `@vanaheimr/dcc` ^0.7.0, `@vanaheimr/cose` ^0.21.0 and `@vanaheimr/metrological-cbor` ^0.16.0, each
  in a single copy. This library reads PTB certificates with the XML parser and the schemas of DCC only, not with the parts
  that 0.6.0 and 0.7.0 write otherwise.
- The vectors of WWCPPOIConformanceTests `96835ab`: change sets signed by keys of two kinds (D41), and what a history and the
  head selection take and refuse of signatures given again, checkpoints, snapshots and final checkpoints (D43 to D50); 157
  trust lists and curator anchors, 154 meter keys and their certificate chains, 44 historical evidences and 65 prices of
  sessions more. Four of them still mark this library as deviating (D62, above); it is held to them.

### Migration

- **Redacted archive segments:** redact each segment redacted with 0.9.0 again, from the original where it is kept, with the
  same targets. 0.9.0 left entities below a target in the commits, the archived price and status statements of what was
  erased, a target written in another spelling in the base, and a base redacted already as it was. Verifiers need this
  version to read segments with erased statements, and the checkpoints of their batches. The roaming network and its
  operator can not be erased from a segment: `redactArchiveSegment` throws for them now, where 0.9.0 left them in the base.
- **Trust anchors** are refused with a URL whose host is not in ASCII or percent-encoded (write `xn--…`), is no valid
  host or a number and no IPv4 address, alone or at the end of an IPv6 one, with a port out of 1 to 65535 or with
  leading zeros, with user information, white space, control characters or a backslash, without a scheme, or of a
  roaming network written in another case than the `@id`; and with `"minConsensus": null`. Check the trust anchors your
  application ships or stored, QR codes included, before upgrading.
- **Roaming networks** naming `urls` their trust anchor would not take are refused, also in a version published already.
- **HTTP client:** the servers of a call share its time, of three the first one has 10 of the 30 seconds. Raise
  `budget.limits.maxVerificationTimeMs` to wait longer. Pass `lastSeen` to `POIClient.chargingStation` to pass over
  servers with outdated answers, and handle its `OutdatedAnswersError`; without it nothing changes.
- **Head selection:** `selectCanonicalHead` counts the signatures of a commit given again and refuses checkpoints and
  snapshots it took, so it may choose another head than 0.9.0. Do not take a head chosen by 0.9.0 as the only possible one.
- **Archives and absence proofs:** a checkpoint given twice beside a segment and empty arrays of archived statements are
  refused, and so are absence proofs through a child array out of order.
- **Evidence records** naming a checkpoint twice are refused.
- **Tariffs:** the validity of a tariff is asked at the beginning of the session alone, and an element limited to a
  `maxDuration` or `maxEnergy` of 0 never applies: a session may cost otherwise than calculated by 0.9.0. What is out of the
  range of a decimal is a `POIError`, no longer a `RangeError`.
- **Publications:** identifiers with a control character from U+007F to U+009F and public URLs that `URL` had to repair are
  refused in trust lists, curator anchors, witness policies, receipts and epoch recoveries.
- **Verification reports** name 0.10.0 as their software. A report of 0.9.0 is not replayed exactly any more: confirm it with
  `replayVerificationReport(…, { match: 'findings' })`.
- **Words:** more refusals take the words of WWCP_POI3. Code or tests matching the messages of 0.9.0 may have to follow them;
  the `reasonCode`s are the stable part.
- No export of 0.9.0 is removed; `LastSeenVersions`, `OutdatedAnswersError` and the type `OutdatedAnswer` are new.
- `@vanaheimr/dcc` is ^0.7.0, `@vanaheimr/cose` ^0.21.0 and `@vanaheimr/metrological-cbor` ^0.16.0, where 0.9.0 had ^0.5.0,
  ^0.20.0 and ^0.15.0. The minimum runtime remains Node.js 24.11. A range of `^0.9.0` does not take 0.10.0.

## 0.9.0 (2026-12-22)

Calibration laboratories as a party of their own with their accreditations, and the XML calibration certificate of the
PTB (DCC), as WWCP_POI3 `9634070` has them; signed verification reports that can be replayed offline, exactly or by
their findings; observation archives, the comparison of several servers and a budget for every call of the HTTP client;
the status statements of a checkpoint checked as WWCP_POI3 checks them (12.6); price and status statements read in its
order and words; and identifications compared without case as .NET compares them. The vectors of
WWCPPOIConformanceTests `f541f54` hold, none deviating. See [Migration](#migration) before upgrading: Node.js 24.11 is
required, calibration laboratories are no conformity assessment bodies any more, and calls of the HTTP client are
limited in total.

- Split change application, network reading and reference checks into domain modules. Existing
  entry points remain available. Merge and ordinary changes use the same per-change validation.
  Deferred checks belong to the individual change, and reference indexes expire with the outer review.
- Added regression tests for merge digests, captured old values, refusal order and index isolation.
  Added individual branch floors for the extracted modules and retained aggregate coverage checks.
- Added pinned Prettier formatting and CI checks for source, examples, tests and tooling.
  Generated tables and frozen interoperability vectors are excluded.

- Added local observation archives with scoped SHA-256 manifests and deduplicated originals.
  An explicit point capacity can exceed the existing 4096 default without dropping fork evidence.
- Added `POIClient.compareChargingStation` and offline head comparison. Only matching complete
  responses can advance heads. Authenticated conflicts survive an unsuccessful selection.
- All HTTP client methods now share a per-call budget across downloads, failover and verification.
  Defaults are 32 requests, 64 MiB of decoded bodies and 30 seconds total. Review these limits
  when migrating clients that previously used long or unlimited per-response timeouts.

- Added v1 verification reports for QI bundles, historical meter keys and A10 session evidence.
  Capture ordered input digests or full original bytes, policy, trust pins, time basis, algorithm
  observations, resource use and decisions. Export canonical JSON or deterministic Metrological CBOR,
  authenticate COSE_Sign1 reports under a pinned key and replay with independent local inputs.
- Verification reports record `createdAt`, when they were created by the wall clock of their
  creator (`Date.now`, or `options.now`), signed apart from the chosen `evaluatedAt`. An exact replay
  excludes it besides `usage.elapsedMs`. `replayVerificationReport(…, { match: 'findings' })` compares
  only inputs, configuration and decision, and `software.name` may name other implementations, so that
  reports of earlier versions or other software can be confirmed (REQ-REPORT-013/014).
- Isolated network measurement key caches per verification budget. Prior runs no longer change
  hash counts or allow a later verification to pass with insufficient budget.
- Added twelve report criteria to the audit matrix, four coverage thresholds and an offline
  A17 report example to the audit package.

- The audit package pins `SPECIFICATION.md` of WWCP_POI `9634070` instead of `c688bcc`: calibration
  laboratories, comparison without case, RSA and ML-DSA-44-Ed25519, and checkpointed statements of an
  algorithm of their epoch. Eight criteria link the existing tests and vectors of these rules
  (REQ-CONTENT-020, REQ-CHANGE-022/023, REQ-PRICE-054, REQ-STATUS-024, REQ-QI-021..023).
- Added focused refusals for calibration laboratories, mirroring CalibrationLaboratoryTests of
  WWCP_POI3: reading accreditations, one accreditation once in a version without case, the key usages
  of a laboratory and the RNO as the owner of accreditations (REQ-CONTENT-021/022, REQ-OWNER-034/035).
- A change the roaming network operator owns and did not sign is refused in the words of WWCP_POI3:
  "needs a signature by a signing key of the roaming network operator '…'!" instead of "by one of the
  signing keys of". The certificates of its signing keys name each kind of key on its own, and a signing
  key is named with "that may sign 'party'" where one of its keys signed that may not sign it.

- Added 14 PTB XML calibration criteria to the audit catalogue. The optional verification trace now
  distinguishes parsing, laboratory lookup, each signature, accreditation, equipment identity,
  revocation, conformity, recalibration and bundle target selection. Waived failures remain visible.
- Extended per-module branch coverage checks to PTB XML, observed versions, price publication,
  history replay and application, network reading and references. Added snapshot and DCC regressions.

- Updated the direct `@vanaheimr/metrological-cbor` dependency to 0.15.0. Node now loads the same
  ESM build through `import` and `require()`. The encoder and decoder retain the 0.14.0 behavior,
  including leading U+FEFF in text and byte strings independent of reused Node buffers.
- Updated the direct `@vanaheimr/cose` dependency to 0.20.0. WWCP/POI verifies signed reports
  with pinned keys and does not use the new certificate chain option.
- Updated `@vanaheimr/dcc` to 0.5.0. DCC now shares COSE 0.20.0 and Metrological CBOR 0.15.0
  with WWCP/POI, one copy of each. The XML parser rejects non-breaking spaces outside the root
  element. Ordinary trailing XML whitespace remains part of the original text. The binding of
  X.509 chains in COSE signatures of DCC 0.5.0 does not concern WWCP/POI, which reads XML
  certificates and their XML signatures only.

- Binary HTTP responses follow the same strict UTF-8 and BOM rules as offline JSON. Set
  `retainOriginalBytes` to preserve the successful response bodies. This requires a binary transport.
- Current version comparisons report `matches` on repeated heads, including after an advance.
- Region names, aliases and UTC offsets for tariff calculations use the bundled IANA database 2026f.
  Record `TIME_ZONE_DATABASE_VERSION` alongside the evidence. Mis-cased aliases are now rejected on Node 24 too.
- Nightly distinguishes a clean npm audit, findings and an incomplete audit for each dependency scope.

- The minimum Node.js version is now 24.11.0, the first Node 24 release supported by tsup 9.
  CI and nightly test that exact release on Ubuntu, the latest 24.x on Windows and Node 26 on Ubuntu.
- Updated `@noble/curves` to 2.5.2, `@noble/hashes` to 2.5.1 and `@noble/post-quantum` to 0.8.1.
  Updated globals to 17.15.1, Playwright to 1.66.1, typescript-eslint to 8.77.0 and Vite to 8.4.5.

- `History.takeCheckpoint` takes the status statements a checkpoint names as well, `{ statusStatements }`, as
  `GET ~/history/checkpoints/{checkpointId}/statusStatements` gives them, and checks them where the checkpoint names any,
  after the price statements, as `CheckCheckpointStatusStatements` of WWCP_POI3 checks them, in its order and words
  (12.6): its tree, their roaming network, split views, `signedAt`, the algorithms of the epoch, and their signatures by
  the signing keys of their operators in the version of the checkpoint or of the checkpoint before ("The status statement … of the checkpoint '…'
  is invalid: …"), a key restricted to another algorithm included. 0.8.0 took the checkpoint without them.
- `verifyCheckpointStatusStatements` refuses a statement signed after the checkpoint in the words of WWCP_POI3, by its
  digest: "The status statement … was signed after the checkpoint '…' was made!", where 0.8.0 named its sequence and
  entity. It refuses a statement of an algorithm the epoch of the checkpoint does not accept (11.1, Achim's decision),
  "The signature algorithm 'ES256' of the status statement … of the checkpoint '…' is not one of the epoch 2, Ed25519!",
  and takes the profiles of that epoch as a third argument, as `verifyCheckpointPriceStatements` does: for a checkpoint
  of a later epoch than the first, without them it refuses ("The profiles of the epoch 2 of the checkpoint '…' are not
  known here!").
- The vectors of WWCPPOIConformanceTests `d15d582`, the status statements a checkpoint names (12.6), in a second epoch
  of Ed25519 alone as well, are mirrored; the harness passes the `statusStatements` of a `takeCheckpoint` step.
- The vectors of WWCPPOIConformanceTests `e43ec7f`, the keys of the status statements a checkpoint names (12.6, 12.3):
  a key of the checkpoint before or a new one taken, an expired one or one of two checkpoints before refused.
- `StatusStatement.parse` refuses in the words of WWCP_POI3 (Achim's decision): "Missing or invalid sequence!", "Invalid
  administrative status of the EVSE status statement!" (no longer naming the status), "The entity type of a status
  statement must be ChargingPool, ChargingStation or EVSE!", "Unknown property '…' of a status statement!" (checked
  before `@context`, as WWCP_POI3 does) and "Unknown property '…' of a status reservation!". An embedded reservation is
  refused as "Invalid reservation of the status statement: …", its expiresAt not written as a timestamp of POI as "The
  expiresAt of a status reservation must be written as yyyy-MM-ddTHH:mm:ss.fffZ!".
- `StatusStatement.parse` refuses a missing or other role as WWCP_POI3 does, "A status statement is signed in the role
  'chargingStationOperator'!", no longer naming the role given (Achim's decision). The vector of WWCPPOIConformanceTests
  `bcd9b64` names the whole sentence.
- `PriceStatement.parse` refuses a missing or other role as WWCP_POI3 does, "A price statement is signed in the role
  'chargingStationOperator'!", no longer naming the role given (Achim's decision). The vector `priceStatement-role` of
  WWCPPOIConformanceTests `6617e43` names the whole sentence.
- The `publicKey` of an `EVTalerSignedMeterValue` may also be the Base64 of the text "oca:base16:asn1:" followed by the
  DER of the SubjectPublicKeyInfo in Base16, upper or lower case, as OCPP stations send it after the application note of
  the Open Charge Alliance (WWCP_POI bceb020). It is kept and compared as sent; the measurement key of the proof is
  selected by the DER it names. One whose Base16 is empty, of odd length or no Base16 is refused: "The public key of a
  signed meter value in the form "oca:base16:asn1:" must give its DER in Base16!".
- `PriceStatement.parse` reads a price statement as `RoamingNetworkPriceStatement.TryParse` of WWCP_POI3 does (12.1),
  in its order and words (Achim's decision): "Unknown property '…' of a price statement!" (before `@context`), "The
  JSON-LD context of the price statement must be '…'!", "The entity type of a price statement must be ChargingPool,
  ChargingStation or EVSE!", "The beginning/end of the validity must be written as yyyy-MM-ddTHH:mm:ss.fffZ!", "The
  signing timestamp must be written as …!", "Missing or invalid sequence!" (still 0 to 2^53 − 1), "A price statement
  requires an algorithm, a key identification and a value!" (none of them empty). It newly refuses an `entityId` that
  is no identification of its entity type ("Missing or invalid identification of the EVSE of the price statement!",
  as `de*gef*e1*1` of a lower case `e`), an `after` that is no checkpoint identification, a `signer` other than the
  operator of the entity ("A price statement of the EVSE '…' is signed by its operator '…'!"), and a `validUntil` equal
  to `validFrom` ("A price statement must be valid until after it is valid from!", 12.6).
- The vectors of WWCPPOIConformanceTests `6449399`: 16 price statements refused as 12.1 reads them (`9193b4a`), the key
  of a signed meter value in the form of the OCA (`bb5c5fe`), and an entity spelled in other case or of a lower case
  marker.
- The vectors of WWCPPOIConformanceTests `ca9cb31`: a price statement whose sequence lies beyond 2^53 - 1, 2^63 - 1 or
  2^64 - 1 is refused with "Missing or invalid sequence!", by WWCP_POI3 since `6510cb3` in the same words.
- The vectors of WWCPPOIConformanceTests `bdc9aa1` and `cca691b`: identifications compared without case beyond ASCII.
  Two bodies LAB-Ä and LAB-ä are one, and so are LAB-𐐀 and LAB-𐐨, compared character by character, not by UTF-16
  code unit; LAB-ᾳ and LAB-ᾼ, a certificate VDı:… under the VDI and ſGS:… under the SGS are marked as
  deviation D40 of WWCP_POI.TS, which compares them otherwise than `OrdinalIgnoreCase` of .NET.
- Identifications compared without case are compared as `StringComparison.OrdinalIgnoreCase` of .NET compares them
  (D40, Achim's decision): every character, a whole code point, by its simple upper case, and none beyond ASCII as one
  of ASCII. Two bodies LAB-ᾳ and LAB-ᾼ are one, a certificate VDı:… is not under the VDI nor ſGS:… under the SGS,
  where 0.8.0 took ı as I and ſ as S and kept ᾳ apart from ᾼ. The upper cases come from the tables of .NET 11
  (`src/network/ordinalCasing.ts`, written by `dotnet run scripts/ordinal-casing.cs`), not from the Unicode version of
  the JavaScript engine. This holds for the parties, releases and certificates of change sets, the duplicate checks of
  a version, the well-known data licenses and the QI-Digital documents of a bundle and the bodies they name as well,
  which compared by `toUpperCase` or `toLowerCase` before.
- The vectors of WWCPPOIConformanceTests `ab6dab5`, what a status statement and its reservation are (12.6): 3 taken,
  16 refused, each in the same words by both implementations.
- Calibration laboratories are a party of their own, as WWCP_POI 9634070 makes them (SPECIFICATION.md 4.1, Achim's
  decision): the ninth child list `calibrationLaboratories` of a roaming network (`calibrationLaboratoryIds` in its
  effective tree), signing keys of the usage `calibrationCertificates`, and accreditations the roaming network operator
  states, each number once in the network. **Breaking:** a laboratory is no conformity assessment body any more; EM-LAB
  of QA moved from `conformityAssessmentBodies` to `calibrationLaboratories`. A digital calibration certificate is
  signed by a key of its laboratory for `calibrationCertificates`, and its `calibrationLaboratoryCode` must be the
  number of an accreditation of its laboratory for the type of its item, valid when it was signed ("The calibration
  laboratory code '…' of the digital calibration certificate '…' is no accreditation of the calibration laboratory '…'
  for an energy meter valid at …!").
- `PTBCalibrationCertificate`: the digital calibration certificate of the PTB in its XML (concepts/QIDigital.md 3.4,
  example A17), as `PTBCalibrationCertificate` of WWCP_POI3 reads and checks it, in its order and words: UTF-8 without
  a byte order mark, no DOCTYPE and no processing instruction, the schemas of DCC 3.4.0-rc.4 (`@vanaheimr/dcc`, a new
  dependency), its laboratory, its item and its dates named by reference types of `wwcp`, one or two enveloped XML
  signatures of the whole document in exclusive canonicalization, each by a signing key of its laboratory for
  `calibrationCertificates` whose public key it gives (`dsig11:DEREncodedKeyValue` or `ds:RSAKeyValue`), valid on
  the whole issue date and now; the accreditation of its laboratory on that day. `verifyQIDigitalBundle` takes them as
  `xmlDocuments`, after the JSON documents, as `ptbCalibrationCertificate` entries (with `keyIds` of all their
  signatures; every entry has `keyIds` now); its policy has `requireAccreditedCalibration`, true unless set false.
- **Breaking:** `qiDigitalBodyIds` names the conformity assessment bodies alone; `qiDigitalLaboratoryIds(documents,
  xmlDocuments)` names the calibration laboratories, which a station proof gives by `?calibrationLaboratoryIds=`
  (8.4). `POIClient.chargingStation` takes `calibrationLaboratoryIds`, `POIClient.qiDigital` takes `xmlDocuments`
  and asks for both lists.
- The vectors of WWCPPOIConformanceTests `f541f54` are mirrored: the accreditations of calibration certificates and
  bundles under `requireAccreditedCalibration` (`poi-qidigital.json`), the XML calibration certificate of the PTB
  (`ptbCalibrationCertificate`), D40 no deviation any more; the frozen run `csharp-9634070` (examples A1 to A17, the
  AT 2026-12-20T20:12:45.000Z) replaces `csharp-c94c762`, and `examples/validate-examples.ts` checks example A17.

### Migration

- **Node.js:** the minimum is 24.11.0, where 0.8.0 ran on Node 22.18. The package remains ESM-only.
- **Calibration laboratories** are the child list `calibrationLaboratories` of a roaming network, no longer conformity
  assessment bodies. A network holding its laboratory among the `conformityAssessmentBodies` must move it, give it its
  accreditations and a signing key for `calibrationCertificates`: a calibration certificate is verified against these
  alone. `qiDigitalBodyIds` no longer names laboratories; ask for them with `qiDigitalLaboratoryIds` and pass
  `calibrationLaboratoryIds` to `POIClient.chargingStation`. A QI-Digital bundle requires an accredited calibration
  unless its policy sets `requireAccreditedCalibration: false`.
- **HTTP client:** every call has a budget of 32 requests, 64 MiB of decoded bodies and 30 seconds in total, failover
  and verification included, whatever its `timeout`. Set `budget: { maxRequests, maxTotalBytes, limits }` for more.
  Answers must be strict UTF-8 without a byte order mark.
- **Status statements of a checkpoint:** `verifyCheckpointStatusStatements` needs the profiles of the epoch of the
  checkpoint as its third argument for a later epoch than the first, or refuses: pass `history.epoch.profiles`.
- **Price statements:** `PriceStatement.parse` newly refuses an `entityId` that is no identification of its entity type,
  an `after` that is no checkpoint identification, a `signer` other than the operator of the entity and a `validUntil`
  equal to `validFrom`.
- **Identifications** are compared without case as .NET compares them: `ı` is no longer an `I` nor `ſ` an `S`, and `ᾳ`
  equals `ᾼ`. Identifications of ASCII are compared as before.
- **Time zones** of tariffs come from the bundled IANA database 2026f, not from the JavaScript engine; an alias in
  another case is refused.
- **Words:** refusals of price and status statements and of changes the roaming network operator owns take the words of
  WWCP_POI3. Code or tests matching the messages of 0.8.0 may have to follow them; the `reasonCode`s are the stable part.
- No export of 0.8.0 is removed.
- `@vanaheimr/dcc` ^0.5.0 is a new dependency; `@vanaheimr/cose` is ^0.20.0 and `@vanaheimr/metrological-cbor` ^0.15.0,
  where 0.8.0 had ^0.17.0 and ^0.13.0. The package is 7.7 MB unpacked, where 0.8.0 was 5.8 MB. A range of `^0.8.0`
  does not take 0.9.0.

## 0.8.0 (2026-12-14)

The 24 signature algorithms of section 4 of `SPECIFICATION.md`, with RSA (`PS256` to `PS512`, `RS256` to `RS512`) and
the composite `ML-DSA-44-Ed25519`; the price statements of a checkpoint checked as WWCP_POI3 checks them, the algorithm
of its epoch and the keys of their operators included (12.3, 11.4); five RFC 10073 composite measurement key profiles;
long-term checkpoint evidence and trusted archive segments; verification budgets, traces and reason codes; and an
external audit package with a requirements catalogue of 573 criteria. Every decision where this library and WWCP_POI3
differed since 0.7.0 is taken (`docs/parity-decisions-0.8.0.md`): the vectors of WWCPPOIConformanceTests `eadfc53` hold
on WWCP_POI `4f3b713`, none deviating, and every refusal they name is worded as WWCP_POI3 words it. See
[Migration](#migration) before upgrading: epochs are identified with their signature algorithms in ordinal order, JSON
with unpaired surrogates is read as WWCP_POI3 reads it, a required price publication is enforced, a historical
authorization expires, and the words of many refusals change.

Where this library and WWCP_POI3 decided differently since 0.7.0, `docs/parity-decisions-0.8.0.md` records the
decision on each. This library returns to WWCP_POI3 in these:

- A low tag number written in the high form is refused in the words of BouncyCastle, "corrupted stream - high tag number
  < 31 found", in BER as well (P14).
- The commit identification of a proof of a commit is read as written: one of another width or spelling does not lead
  to the commits of the checkpoint (P6), no longer refused as it is read.
- `verifySessionPriceEvidence` reports a price that fails, with its reason codes, before a missed required publication,
  which it refuses only where the price holds; the publication is named last among the reason codes. "Required price
  publication evidence is incomplete" is a diagnostic only for `requirePublication`, where the checks reach their end
  as in WWCP_POI3: a price selected, of an unsupported profile as well (P11).
- An epoch recovery is read in the order of WWCP_POI3: the new key statement at `signedAt`, or now where it names none,
  then the reason, then the `signedAt` / `validUntil` window (P15).
- The holder renewing its own signing key certificates is found as WWCP_POI3 finds it: what a change adds and removes,
  compared as multisets with the version, are certificates of one holder, also by `RemoveProperty`; a certificate it
  can not read names none, and the quorum is needed (P16).
- A price or status statement of another roaming network in the statements of a checkpoint is refused in the words of
  WWCP_POI3, "The price statement {digest} is one of the roaming network '{id}'!" (D).

WWCP_POI3 `62ca911` takes the decisions where it follows this library (D, P1 to P7, P12, P13, P17). With it:

- A declared `algorithm` of a measurement key must be the one of the key, in the names of the specification as
  WWCP_POI3 names them (`ECDSA-secp384r1`, `EdDSA-Ed25519`, `ML-DSA-65`, ...); any other text, number or `null` is
  refused as `invalid-key`, "The declared measurement key algorithm does not match the key!", before the certificate
  chain (P12).
- Price and status statements of a charging station lying more than 1,000,000 beyond the one before are refused in the
  words of WWCP_POI3, "The price statement {n} of the {type} '{id}' lies more than 1000000 beyond the one before, {m}!",
  status statements as well, each pair before it is followed (P7).
- A commit naming a parent twice is refused with "A commit must not name a parent twice.", a checkpoint of no commits
  with "A checkpoint has at least its own commit." (D).
- "Historical authorization is outside its operation deadline!" (P1) and "Invalid UTF-8 in JSON document!" (P17) end
  as WWCP_POI3 ends them.

WWCP_POI3 `aa474ac` takes the composite measurement keys (P8), the long-term checkpoint evidence (P9) and the trusted
archive segments (P10) as this library verifies them, in its words; no decision of this list leaves a deviation.

The signature algorithms of SPECIFICATION.md section 4 are the 24 of WWCP_POI `04e3eb7`, as WWCP_POI3 signs and verifies
them through Styx: besides the 17 before, `PS256`, `PS384`, `PS512` (RSASSA-PSS, MGF1 of the same hash, any salt as long
as the hash), `RS256`, `RS384`, `RS512` (RSASSA-PKCS1-v1_5), each of an RSA key of at least 2048 bits, and
`ML-DSA-44-Ed25519`, the composite MLDSA44-Ed25519-SHA512 of RFC 10073, valid only where both of its components are.
0.7.0 refused them as "Unknown or noncanonical signature algorithm '…'!", in every signature and in the profiles of an
epoch; `SIGNATURE_ALGORITHMS` names them, and `verificationKeyLength` of an RSA key is the width of its modulus.

`verifyCheckpointPriceStatements` refuses a checkpoint naming a price statement signed with an algorithm its epoch does
not accept (11.1, 12.3, Achim's decision on 11.4/12.3), in the words of WWCP_POI3: "The signature algorithm 'ES256' of
the price statement … of the checkpoint '…' is not one of the epoch 2, Ed25519, ML-DSA-65!". It takes the profiles of
the epoch of the checkpoint as a third argument; for a checkpoint of the first epoch they are its own, for one of a later
epoch without them it refuses: "The profiles of the epoch 2 of the checkpoint '…' are not known here!".
`History.takeCheckpoint` takes the price statements a checkpoint names as a second argument, `{ priceStatements }`, as
`GET ~/history/checkpoints/{checkpointId}/priceStatements` gives them, and checks them where the checkpoint names any, as
`CheckCheckpointPriceStatements` of WWCP_POI3 checks them, in its order and words, before it takes the checkpoint: its
tree, their roaming network, split views, `signedAt`, the algorithms of the epoch, and their signatures by the signing
keys of their operators in the version of the checkpoint or of the checkpoint before ("The price statement … of the
checkpoint '…' is invalid: …"). A statement signed after the checkpoint is refused in the words of WWCP_POI3, by its
digest: "The price statement … was signed after the checkpoint '…' was made!".

The vectors of these decisions, of WWCPPOIConformanceTests `f31bae8` (D29 to D39, none a deviation of either
implementation any more, the price and status statements more than 1,000,000 beyond the one before at the boundary,
the replays of templates, groups and epoch boundaries, and of profiles naming their signature algorithms out of order
or twice, identified as written, and of epochs and epochs before naming a property they do not have, and the effective members of the templates of an operator), and the chains of key statements of WWCPPOIConformanceTests
`47793a3` signed with `RS256`, `PS256`, `PS512` and `ML-DSA-44-Ed25519`, a PSS salt of 20 bytes, a broken Ed25519 part
and an RSA key of 1024 bits refused, and the price statements of checkpoints of WWCPPOIConformanceTests `d00d814`, given
along with them or not, in any order, of another network or a split view (12.3, 11.4), and the keys
of those statements of WWCPPOIConformanceTests `75739f4` (of the checkpoint before, unknown, of another usage, expired,
of two checkpoints before), and of WWCPPOIConformanceTests `eadfc53` the chains of key statements
signed with `PS384`, `RS384` and `RS512`, refused for a broken ML-DSA-44 part and an `RS256` signature of an Ed25519
key, and checkpoints naming price statements of the new algorithms, in the first epoch and in an epoch accepting
`ML-DSA-44-Ed25519` and `PS384` only, are mirrored. The harness passes the clock of the operation of a historical trust context
(`trust.clock`), checks `meterKeyValidity`, reads session prices as WWCP_POI3 reports them (`assessSessionPriceEvidence`,
`requiredPublicationIncomplete`), refuses `invalidUTF8Inputs` as bytes and verifies the `evidenceChains` and
`trustedArchiveSegments` of `poi-lifecycle.json`, of the capabilities `evidenceChain` and `trustedArchive`. With them,
"Required price publication evidence is incomplete" is also named for a price of an unsupported profile, as WWCP_POI3
names it (D36, P11).

- Add `entityETags` for standalone representations and reject `effectiveTree` in
  entity preconditions in accordance with section 8.3. This tightens legacy reader behavior.
- Enforce genesis revision zero, distinct merge parents, nonempty checkpoint intervals,
  coherent proof identifier widths and exact Merkle leaf hash lengths.
- Allow an operator identity holder to renew its own signing certificates under section 4.1.
  Changes to another holder's certificates and member key recovery retain quorum checks.
- Add six coverage floors for tree, history and ETag modules. Check all 24 change signature
  algorithms and distinguish a selected head from its quorum-backed revision.
- Count equivalent signatures once in price trees. Reject foreign networks in full price and
  status checkpoint sets, advances above 1,000,000 between supplied prices of one entity and
  noncanonical reservation provider IDs. A single price observation needs no earlier history.
- Add branch coverage floors for effective members, price statements and operational status.
  Link template precedence, strong and weak groups, offer schedules and signed statement
  checks to the specification. Compare price trees of sizes zero through nine with Node SHA-256.
- Expand the audit catalogue to 573 criteria covering serialization, replay, authority, meter and document
  keys, absence proofs, checkpoint evidence, recovery, prices, consent, QI-Digital
  and status. Validate individual session price verdicts against frozen vectors.
- Test re-signed epoch handoffs and add branch coverage floors for eleven more modules.
  Add explicit `allowEmptyTrustedCertificates` for unanchored verification with an empty
  pin set. Keep the default rejection of empty pins and enforce configured nonempty pins.
- Reject malformed tariff validity bounds, invalid QI-Digital and status policy flags,
  invalid compromise times and missing or inexact availability window bounds.
- Compare historical commit IDs ordinally. Reject malformed meter sources and
  publication policies. Include the external issuing CA in both certificate validity bounds.
- Apply the two MiB indented UTF-8 limit to trust transitions supplied as text or objects.
  Require an explicit recovery time, integer quorum thresholds and preservation of the
  operator identity and unrelated network metadata during credential rotation.

- Add opt-in long-term checkpoint evidence verification with independently pinned
  observations, historical authority coverage, algorithm lifetimes and per-algorithm
  public key lengths. Include a runnable renewal example and ten more audit requirements.
- Exercise Merkle paths, absence, JSON, signed fields, policy deadlines and resource
  limits with reproducible generated tests. Reject fractional Merkle indices and report
  malformed UTF-8 as `INVALID_JSON`. Report broken renewal links as `EVIDENCE_CHAIN_INVALID`.
- A quorum missed under the algorithm policy of `verifyCheckpointEvidenceChain` names the policy (`EVIDENCE_KEY_TOO_SMALL`,
  `EVIDENCE_ALGORITHM_INVALID`, `EVIDENCE_RENEWAL_OVERDUE`) only where the signatures it denied would have reached it;
  otherwise it stays `CHECKPOINT_QUORUM_NOT_REACHED` or `WITNESS_QUORUM_NOT_REACHED`. The signatures are counted again
  without the policy, the verified ones from the signature cache of the operation.

- Pin the WWCP/POI specification for offline review, `SPECIFICATION.md` of WWCP_POI `c688bcc`, with the rules of the
  decisions since 0.7.0: invalid UTF-8 (section 1), `effectiveTree` preconditions (4, 8.3), price and status statements
  more than 1,000,000 beyond the one before (12.4, 14.11), the operation deadline (13.2), the indented size of a trust
  transition (13.3), the declared algorithm of a measurement key (14.1), composite ML-DSA measurement keys (14.1),
  verified and trusted archive segments (10.6) and long-term evidence chains (14.13), each linked to a requirement.
  Link frozen acceptance and refusal vectors to requirements and list partial evidence separately.
- Check the source dependency boundary and compare two offline builds, their npm archives
  and the tested distribution. Include both reports in audit packages. Support detached
  OpenPGP signatures on clean, signed revisions.

- Add `npm run audit:package` to capture a revision, fresh test results, code and requirements
  coverage, dependency inventories, benchmarks and SHA-256 checksums. Verify extracted files
  offline with `npm run audit:verify -- <directory>`.

- Add an [external audit guide](docs/audit/README.md), a versioned requirements catalogue,
  a generated traceability matrix and trust and threat models. CI checks the metadata and
  matches both sides of each requirement to passing Node tests on every platform.

- Add opt-in synchronous `VerificationBudget` limits, cancellation, operation counters and bounded reuse
  of signature checks and decoded key material. Interrupted checks expose `incomplete: true`.
  Trace consumers should handle the additional `incomplete` result.
- Reuse the counted station attestations within a historical candidate and index price links and archive
  boundaries. Add `npm run benchmark` for reproducible offline workloads on all five composite profiles.

- Separate signer selection, historical revocation checks, price assignment, inclusion proofs,
  archive batch verification and QI-Digital policy checks into smaller reviewable functions.
- Extend negative tests for the six verification modules. Add `npm run test:coverage:verifier`
  with per-module branch thresholds and publish HTML and JSON coverage on the Node 26 CI job.

- Add `POIError.reasonCode`, `POIErrorCode`, structured failures from `check()`, local trust refusal codes
  and `SessionPriceVerification.reasonCodes`. Preserve existing exception messages and measurement key codes.
- **Breaking:** a failed `Checked<T>` requires `reasonCode`, so an object literal of the type written by a consumer needs
  it as well. The `code` of a `MeasurementKeyError` stays the problem in lower case, as WWCP_POI3 and the conformance
  vectors name it (`invalid-key`); its `reasonCode` is upper case, as every other one.
- `SignatureConstraint`, the type of the constraint `verifyCheckpointEvidenceRecord` and the historical verifiers take,
  is exported.
- A `trust.signature` step of a key not valid when it signed names the disposition `time`, no longer `counted`.
- Every text file is checked out in LF (`.gitattributes`), so that the reproducible build, the package audit and the
  software boundary hash the same bytes whatever `core.autocrlf` says. The nightly run does what the gate does, the audit,
  the vectors, the rebuild and the coverage floors included, runs the generated corpus under a seed of each night and
  reports where `SPECIFICATION.md` of WWCP_POI master differs from the offline copy of the audit.
- Add an optional caller-owned `VerificationTrace` and an offline example for successful and revoked
  historical assignments. Diagnostic fields are local to the verifier. Wire documents and signing bytes stay unchanged.

- **Migration for price verification.** `verifySessionPriceEvidence` now throws on missing, incomplete or invalid
  required publication, including a positive witness threshold. Use `assessSessionPriceEvidence` to retain the
  diagnostic report in that case. Meter and price results expose the checkpoint-only `checkpointPolicy` verdict.
- **Migration for historical replay.** Historical authorization expires after 60 seconds of operation time.
  An explicit `now` no longer suffices to replay a past evaluation. Supply a controlled `clock` for offline tests.
- Report price, status and commit coverage in `verifyArchiveSegment` while preserving the original batch counters.
  Add `verifyTrustedArchiveSegment` for full coverage under a locally authorized, continuous checkpoint line.

- Verify five RFC 10073 composite measurement key profiles in DER SPKI, including EVSE meters,
  station meters, station signers and historical assignments. The complete SPKI determines both
  identifiers. Existing single-key and COSE identifiers are unchanged.
- Add an optional exact `keyAlgorithm` constraint to both meter verification requests. It does not
  resolve an ambiguous key selection. A contradictory `algorithm` field on a measurement key
  passed to the parser is rejected. Nonminimal high-tag encodings of low DER tags are refused.
- Keep the existing POI and CA signature policies. No evidence wire format changes are needed.
  The new profiles use the existing `sha256-spki` scheme and retain the original DER value.
- Add five deterministic ChargyCore PTB sessions with witnessed inclusion, `npm run vectors:check`
  and an optional cross-repository consumer check. See `docs/composite-audit.md`.
- Declare the existing locked Noble curve library directly for strict Edwards subgroup checks
  and the ML-DSA library directly for deterministic tests. No additional packages enter the lockfile.
  Consumers using `^0.7.0` need an explicit version update after publication.

- `parseJSON` reads an unpaired surrogate, escaped or not, as U+FFFD, as Json.NET does in WWCP_POI3; a surrogate pair
  stays the character it encodes. A name that is an unpaired surrogate is ordered as U+FFFD (`{"\uE000":1,"\uD800":2}`
  is written with U+E000 first), two names read as U+FFFD are one property named twice and refused ("Invalid JSON at
  position N: the property '…' is named twice!"), and `deterministicCbor` carries such a string in UTF-8 (`EF BF BD`),
  where 0.7.0 refused it.
- `canonicalJSON` orders the properties of an object built in code by their names as it writes them, an unpaired
  surrogate as U+FFFD, as Styx `327a9278` does; two names written alike, e.g. `"\uD800"` and `"\uDC00"`, are refused,
  "The property '…' is named twice and can not be represented as canonical RFC 8259 JSON." `deterministicCbor` refuses
  a string built in code with an unpaired surrogate, as UTF-8 can not carry it; `parseJSON` never yields one.
- The vectors of WWCPPOIConformanceTests name the reason of each of the 27 invalid inputs of `poi-canonical-json.json`,
  among them numbers no decimal holds (`1e30`, more than 28 decimal places, an exponent beyond 1000), in words both
  implementations give; the tests compare it for each. A vector marking a known deviation must differ from what this
  library gives, so that a fix turns its test red. `head-selection-v2-held-base-sufficing-coverage-quorum` of
  `poi-histories.json` holds RNO signatures under `commitSignature/v2` that name only the change set signatures that
  suffice, on a base the history holds; `selectCanonicalHead` counts them.
- For development, Playwright 1.66.0 and @types/node 26.6.12. TypeScript stays at 6.0: typescript-eslint 8.75.0 still
  requires a version below 6.1. Later, the lock file takes 14 patch and minor releases of indirect dependencies, among
  them rollup 4.70.2, minimatch 11.0.12, brace-expansion 5.1.4, ws 8.23.2 and acorn 8.19.2.
- For development, ESLint 10.17.0. Beneath it eslint-scope 9.1.3, and esrecurse with its types is no longer needed.
- For development, tsx 4.23.16, and beneath it @babel/parser 7.29.19, minimatch 11.0.13 and postcss 8.5.35.
- The dependencies are `@vanaheimr/cose` ^0.17.0 and `@vanaheimr/metrological-cbor` ^0.13.0, where 0.7.0 had ^0.16.1
  and ^0.12.0; `@noble/curves`, `@noble/hashes` and `@noble/post-quantum` stay as they were. This library verifies
  certificates with its own X.509 rules and passes on the words of a COSE key cose refuses, which 0.17.0 keeps (only
  the class is now `CoseError`), so none of its verdicts or words change; the vectors of WWCPPOIConformanceTests and all tests pass
  unchanged. Code that imports both packages itself takes the minors with this release.
- Three refusals at epoch boundaries take the words of WWCP_POI3 `28785d2`. The first checkpoint of an epoch naming
  another final checkpoint of the epoch before is refused with both identifications, "The checkpoint names the final
  checkpoint '…' of the epoch before, but this epoch starts from '…'!", and the same final checkpoint with other ETags
  as "The checkpoint names the final checkpoint '…' of the epoch before with other ETags than this epoch starts
  from!"; both were "names another final checkpoint of the epoch before than this history started from!". The next
  epoch of a final checkpoint is refused as "Invalid next epoch of the final checkpoint: …", and a signature
  algorithm the profiles of an epoch name, unknown or noncanonical, as "'…' is no signature algorithm this
  implementation signs with!". The verdicts stay. WWCP_POI3 `83b7dce` refuses the four other replays of epoch
  boundaries in the words of this library (the next epoch not following, a final checkpoint without the next epoch,
  the first checkpoint of an epoch naming a checkpoint of another epoch, and SHA-256 in the first epoch), so that no
  replay of `poi-histories.json` names a reason for each implementation any more.
- Epochs and their profiles are read as WWCP_POI3 `83b7dce` reads them (`RoamingNetworkEpoch.TryParse`,
  `RoamingNetworkEpochProfiles.TryParse`):
  - **Breaking:** the signature algorithms of the profiles are kept each once, in their ordinal order, as WWCP_POI3
    keeps and writes them again (`Distinct().Order(StringComparer.Ordinal)`), e.g. `["ML-DSA-87", "ML-DSA-65",
    "ML-DSA-87"]` as `["ML-DSA-65", "ML-DSA-87"]`. 0.7.0 kept them as given, so a genesis or final checkpoint naming
    them in another order or one twice was identified otherwise than WWCP_POI3 identifies it, and `sameEpoch` told
    such profiles apart where WWCP_POI3 takes them as the same.
  - An epoch that is no JSON object, or whose number is no whole number from 1 to 4294967295, is refused as "An epoch
    must be { epoch, profiles }, its number from 1 on!"; one naming another property than `@context`, `epoch`,
    `profiles`, `previous` and `previousProfiles` still as "An epoch must not name the property '…'!" ("The next
    epoch …" in a final checkpoint, "Epoch recovery newEpoch …" in an epoch recovery), before its number, as WWCP_POI3
    refuses it; a property of the profiles not defined as "Unknown profile '…'
    of an epoch!"; the canonicalization and contexts "…, the one(s) this implementation calculates!", where this
    library said "this library".
  - The epoch before (`previous` of the first checkpoint of an epoch and of the epoch of a snapshot) naming another
    property than `@context`, `epoch`, `checkpointId` and `eTags` is refused first, where it is an object, as "The epoch
    before must not name the property '…'!", as WWCP_POI3 21d915f refuses it; 0.7.0 passed it over.
  - The epoch of a snapshot, its `previous` and its `previousProfiles` are refused as "Invalid epoch of the snapshot:
    …", also the epoch of the root snapshot of `selectCanonicalHead`; the profiles of a genesis as "Invalid profiles of
    the epoch: …", no longer naming the commit; the `newEpoch` of an epoch recovery in the words of the epoch alone.
  - A checkpoint of another epoch than the history is refused as "The checkpoint is of the epoch …, but this history is
    of the epoch …!", one identified with another hash than its epoch as "The checkpoint is identified with sha256, but
    the epoch 2 with sha512!", both no longer naming the checkpoint.

### Migration

- **Epochs are identified as WWCP_POI3 identifies them.** The signature algorithms of the profiles of an epoch are kept
  each once, in their ordinal order: a genesis or final checkpoint naming them in another order or one twice is
  identified otherwise than by 0.7.0, and `sameEpoch` takes such profiles as the same. An epoch, its profiles or the
  epoch before naming a property they do not define is refused, where 0.7.0 passed the epoch before over.
- **Signature algorithms:** `PS256`, `PS384`, `PS512`, `RS256`, `RS384`, `RS512` and `ML-DSA-44-Ed25519`, which 0.7.0
  refused as "Unknown or noncanonical signature algorithm '…'!", are verified; an RSA key of fewer than 2048 bits is
  refused. `SIGNATURE_ALGORITHMS` names 24.
- **Price statements of a checkpoint:** `verifyCheckpointPriceStatements` refuses a statement of an algorithm the epoch
  of the checkpoint does not accept. For a checkpoint of a later epoch than the first it needs the profiles of that
  epoch as its third argument, or refuses: pass `history.epoch.profiles`. A statement signed after the checkpoint is
  refused by its digest, "The price statement … was signed after the checkpoint '…' was made!", where 0.7.0 named its
  sequence and entity. `History.takeCheckpoint` takes the statements as `{ priceStatements }` and checks their
  signatures as well; without them it takes the checkpoint as before.
- **Price verification:** `verifySessionPriceEvidence` throws on a missing, incomplete or invalid required publication,
  a positive witness threshold included; `assessSessionPriceEvidence` keeps the diagnostic report. Meter and price
  results carry the `checkpointPolicy` verdict.
- **Historical replay:** a historical authorization expires 60 seconds of operation time after it began. An explicit
  `now` no longer replays a past evaluation; offline tests supply a controlled `clock`.
- **JSON:** `parseJSON` reads an unpaired surrogate as U+FFFD, as WWCP_POI3 does, where 0.7.0 refused it, and two names
  read so are one property named twice. `canonicalJSON` orders the properties of an object built in code by their names
  as written and refuses two names written alike.
- **Statements and keys:** price and status statements more than 1,000,000 beyond the one before are refused; a declared
  `algorithm` of a measurement key must be the one of the key; an entity precondition naming `effectiveTree` is refused;
  a genesis is of revision 0, the parents of a merge are distinct, and a checkpoint has at least its own commit.
- **Types:** a failed `Checked<T>` has a `reasonCode`, so an object literal of the type written by a consumer needs one.
  A trace step of a key not valid when it signed names the disposition `time`, no longer `counted`, and an interrupted
  check carries `incomplete: true`.
- **Words:** refusals at epoch boundaries, of epochs and their profiles, of the epoch of a snapshot, and many others
  take the words of WWCP_POI3 (see the entries above). Code or tests matching the messages of 0.7.0 may have to follow
  them; no verdict changes by its words alone.
- The API is that of 0.7.0 and more: nothing removed.
- The dependencies are `@vanaheimr/cose` ^0.17.0 and `@vanaheimr/metrological-cbor` ^0.13.0, where 0.7.0 had ^0.16.1
  and ^0.12.0, and `@noble/curves` ^2.5.0 is named directly; `@noble/hashes` stays ^2.4.0. The minimum runtime remains
  Node 22.18, and the package remains ESM-only. The package is 5.8 MB unpacked, where 0.7.0 was 5.5 MB. A range of
  `^0.7.0` does not take 0.8.0.

## 0.7.0 (2026-12-09)

What sections 5.3, 8.4, 8.6, 10.6, 12.6 and 14.7 to 14.14 of `SPECIFICATION.md` add, as WWCP_POI3 implements them:
histories that branch and merge deterministically, with the head a quorum anchors; offer proofs, the cost of a charging
session, customer consent, QI-Digital bundles, status statements, trust lists, proofs of absence, archive redaction,
evidence records and epoch recovery; commit signatures naming the signatures of their change set
(`commitSignature/v2`); X.509 certificate chains of measurement keys; and the effective parking spaces and energy meters
of templates, so that every effective member is calculated. Each comes with the vectors of WWCPPOIConformanceTests, and
`README.md` describes them. The vectors of WWCPPOIConformanceTests `5e3b49c` hold on WWCP_POI `07549ac`, none deviating,
and every refusal they name is worded as WWCP_POI3 words it. See [Migration](#migration) before upgrading: commits,
epochs and attestations 0.6.0 took are refused, a history takes branches it refused, and the words of many refusals
change.

The entries marked **Breaking** below change, within this release, what it adds: trust lists, epoch recovery, evidence
records, certificate chains of measurement keys, merges. What an upgrade from 0.6.0 meets is under Migration.

- Head selection (5.3): `selectCanonicalHead` and `isCanonicalCommitOrder` rank the tips of a history by the quorum of
  RNO commit signatures, checkpoint signatures and root attestations (`tests/headSelection.test.ts`, the
  `headSelections` of `poi-histories.json`).
- Offer proofs (8.4, 14.7): `verifyChargingTariffOffers` and `POIClient.offers` give all charging tariff offers of the
  operator, and of a requested e-mobility provider, that cover and apply to an EVSE, overlapping ones in the order of
  `precedes`, and prove where a provider has none (`tests/offerProofs.test.ts`).
- The cost of a charging session (14.8): `calculateChargingSessionCost` and `calculateChargingSessionCostFromJSON`
  (`wwcp-poi-tariff-calculation/v1`) calculate it from the periods of a session and its tariff or offer, in the time
  zone of the pool across daylight saving changes, refusing energy interpolated across a change of rate
  (`tests/sessionCost.test.ts`, `poi-tariffs.json`).
- Customer consent (14.9): `CustomerConsent`, `CustomerConsentReceipt`, `parseCustomerConsentPolicy`,
  `customerConsentHashes` and `verifyCustomerConsentReceipt`. `verifySessionPriceEvidence` reads an optional
  `consentReceipt` of the evidence and takes an optional `consentPolicy`; its `customerConsent` is no longer always
  `'not-proven'` (`tests/customerConsent.test.ts`).
- Measurement keys (14.1): `verifyMeterKey` takes `meterSource` (`'evse-meter'`, `'station-meter'`,
  `'charging-station'`), `signatureMethod`, `trustedCertificates` and `requireCertificateChain`.
  `parseMeasurementPublicKey` reads P-384, P-521, secp256k1, Brainpool, Ed25519, Ed448 and ML-DSA keys besides P-256,
  and X.509 certificate chains. `verifyHistoricalMeterEvidence` passes the same options through and also refuses a key
  whose certificate thumbprint is revoked (`tests/measurementKeys.test.ts`).
- QI-Digital (14.10): `qiDigitalBodyIds`, `parseQIDigitalDocument`, `verifyQIDigitalBundle` and `POIClient.qiDigital`
  verify certificates and declarations of conformity and calibration certificates as bundles, against a roaming
  network or a charging station proof (`tests/qidigital.test.ts`).
- Status statements (12.6, 14.11): `StatusStatement`, `StatusStatementProof`, `verifyCheckpointStatusStatements`,
  `verifyStatusStatements`, `verifyStatusAvailability` and `POIClient.statusStatements` verify the signed operational
  and administrative status of a CPO, reservation commitments and the availability of an EVSE over a window
  (`tests/statusStatements.test.ts`, `poi-status.json`).
- Trust lists (8.6, 13.4): `TrustListCuratorAnchor`, `TrustList`, `verifyTrustList`, `reviewTrustList`,
  `applyTrustListSelection` and `POIClient.trustList` read curator-signed lists of roaming networks and witnesses, to be
  reviewed before anything of them is trusted (`tests/trustList.test.ts`, `poi-discovery.json`).
- Proofs of absence, archives, evidence records and epoch recovery (8.4, 8.6, 10.6, 14.12 to 14.14):
  - `History.keyStatements` keeps the key statements of the operator across compactions and epochs.
  - `verifyAbsenceProof` and `POIClient.absenceProof` prove an entity absent by its bounding leaves.
  - `redactArchiveSegment` and `verifyArchiveSegment` redact and verify archive segments with their price and status
    statements.
  - `CheckpointEvidenceRecord` and `verifyCheckpointEvidenceRecord` re-anchor checkpoints under sha384 or sha512 and
    ML-DSA.
  - `EpochRecovery` and `verifyEpochRecovery` verify a witness-anchored recovery of an epoch.

  `tests/lifecycle.test.ts`, `poi-lifecycle.json`.
- Also exported: `ordinal`, `isHashAlgorithm`, `merkleTreeHeadToJSON`, the contexts of price statements, checkpoints
  and archive segments, and the context, statuses and helpers of status statements.
- The vectors of EV Taler in `poi-evtaler.json` (57 more, 114 in all): pay URIs, steps, signed meter values, contract
  terms and settlements.

Migration: `SessionPriceVerification.customerConsent` is a `CustomerConsentStatus` now, not the literal `'not-proven'`.
`VerifiedMeterKeyBinding` carries its `meterSource`; bindings of the same meter and key from different sources are
different identities.

- `KeyStatement.verifyChain` no longer carries the refusal "… was signed before the one it follows!", which nothing
  reached: the statement before is verified as valid at the `signedAt` of the one that follows it, so key statements
  out of order are refused, as before, as "… is not valid at …". No verdict and no words change. WWCP_POI `b1d4113`,
  the one commit after `c94c762`, takes it out of `TryVerifyChain`, with "… do not lead to the last of them!", which
  this library never had.
- `verifyCheckpointEvidenceRecord` refuses a record that neither a holder of the operator nor a trusted witness signed,
  also where the policy requires neither the operator's quorum nor a witness, as WWCP_POI3 does: "Checkpoint evidence
  record is witnessed by 0 trusted witness(es), requiring 0!" (D21 of WWCPPOIConformanceTests).
- `verifyAbsenceProof` checks a query to its end also below an ancestor proven absent, as WWCP_POI3 does: every
  remaining step a child array of the kind before it, "Unknown child array '…' on kind '…'!", and the target child
  array one of the last kind, "Unknown target child array '…'!" (D22 of WWCPPOIConformanceTests).
- The vectors of WWCPPOIConformanceTests `2bd1736`: every refusal names its reason, and where the two implementations
  word it otherwise, `reasons` by implementation; the tests hold this library to its own words there.
- `verifyCheckpointEvidenceRecord` counts signatures as WWCP_POI3 and SPECIFICATION.md 14.13 do:
  - A signature that does not count is passed over and spoils no valid quorum. Before, an invalid signature of a known
    key refused the record ("Invalid roamingNetworkOperator signature by …", "Invalid witness signature by …"), so
    anybody could spoil a valid record by adding one.
  - A signature made before `createdAt` counts for nothing.
  - The operator is trusted as it was at the `signedAt` of each signature, not at `createdAt`.
  - The new `policy.revocations` (`[{ keyId, invalidFrom }]`) names compromised keys. A signature by one, or by a
    signing key one certified, made at `invalidFrom` or later, counts for nothing.
  - A witness key counts once.
  - Holders of the operator count also where `requireOperatorQuorum` is `false`, so their signature alone suffices for
    a record.
  - Without the operator, the record is refused for its quorum ("… carries 0 RNO holder signature(s), requiring N!"),
    no longer for the missing operator.
  - A renewal names the record before by its digest in its own `hashAlgorithm`, so it can move from sha384 to sha512.
  Found by a review of WWCPPOIConformanceTests.
- `verifyEpochRecovery` passes over a witness signature made outside `[signedAt, validUntil]` of the recovery, as
  WWCP_POI3 does.
- `poi-histories.json` of WWCPPOIConformanceTests `0c358ae`: three head selections where Beta's root attestation, RNO
  commit signature or RNO checkpoint signature is the value its key gave another input. It is not counted, Alpha alone
  is no quorum, and B4 leads; `selectCanonicalHead` already chose so.
- `poi-lifecycle.json` of WWCPPOIConformanceTests `e8f9491`: twelve more vectors of evidence records and epoch
  recoveries.
  - Ten hold the counting of signatures above.
  - Two are known deviations of this library. D23: an RNO signature naming another `signer` is passed over, where
    WWCP_POI3 counts it. D24: a renewal of another `sourceEpoch` is refused, where WWCP_POI3, as 14.13, does not ask
    for the same one.

  The tests read the new `revocations` and `targetOperator` of the vectors.
- `verifyCheckpointEvidenceRecord` no longer deviates in D23 and D24, as WWCP_POI3 and 14.13 have it:
  - An RNO signature counts by its key and the holder of it, whatever `signer` it names. Before, it was passed over
    where that was not the operator.
  - A renewal chains from the record before by `roamingNetworkId`, `sequence`, `previousRecordDigest`, `createdAt` and
    `targetEpoch`, no longer also by `sourceEpoch`. Before, a renewal of another `sourceEpoch` was refused ("Renewal
    evidence record does not validly chain from previous evidence record!").
- The vectors of WWCPPOIConformanceTests `f81e579`:
  - `poi-lifecycle.json` no longer marks D23 and D24 as deviations of this library; it has no other deviation left.
  - `poi-histories.json` has a new head selection, `head-selection-reordered-changeSet-signatures-not-quorum`: a commit
    signature signs the signatures of the change set in their order (5.4). Reordering them breaks it, so the commit is
    no quorum. `selectCanonicalHead` already chose so.
- The profiles of an epoch identify the genesis of the epoch and the final checkpoint naming it as WWCP_POI3 writes
  them again:
  - without their `@context`;
  - every property named;
  - an absent list of signature algorithms as `[]`, every one;
  - the signature algorithms as given, in their order.

  The same holds for what their signatures sign. Before, they were identified as given, so a genesis leaving
  `signatureAlgorithms` out was taken where WWCP_POI3 refuses it ("The commit identification '…' is not the one of its
  content, '…'!"), and so was such a final checkpoint. `EpochProfiles` keeps the algorithms as given, no longer
  sorted, and `sameEpoch` compares profiles as written, as WWCP_POI3 does (`tests/epochProfilesAsWritten.test.ts`).
  Observed by WWCPPOIConformanceTests with the vectors of `fa7815e`.
- The final checkpoint of the epoch before, `previous` of the first checkpoint of an epoch (11.3), is read and written
  again as WWCP_POI3 does (`RoamingNetworkEpochLink`):
  - It identifies the checkpoint, and is signed with it, as `{ epoch, checkpointId, eTags }`: without its `@context`,
    nothing else besides, the ETags in hex. Before, it was taken as given, so a checkpoint identified over a `previous`
    naming its context was taken where WWCP_POI3 refuses it.
  - What else it names is passed over, as WWCP_POI3 passes it over; before, it was refused.
  - An epoch before that is not an object, has no epoch from 1 on, no identification of 64, 96 or 128 lower hex digits,
    or no ETags is refused in one message: "The epoch before must be { epoch, checkpointId, eTags }!". ETags it can not
    read: "Invalid epoch before: …".
  - `epochLinkAsWritten` is new (`tests/epochProfilesAsWritten.test.ts`).
- Commit signatures naming the signatures of the change set they cover (`commitSignature/v2`, 5.4), as WWCP_POI
  `bbe1c59` has them:
  - A signature of a commit may name the keys of the change set signatures it covers, in their order:
    `changeSetSignatures`.
  - Its input is the commit with exactly those, under `commitSignature/v2`, the names included (`Commit.signingBytes`).
    One naming none stays `commitSignature/v1` and covers every one, in the order the commit holds them.
  - Read as WWCP_POI3 reads it:
    - "The changeSetSignatures of … must be a JSON array of texts!";
    - "… must not name an empty key!";
    - "… must not name the key '…' twice!";
    - and a signature of a checkpoint naming them is refused as any other property.
  - `History.append` refuses a commit with a signature naming one its change set does not hold ("… covers a signature
    of its change set by '…', which the commit does not hold here!"). It also refuses one naming signatures that do not
    suffice for the change set in the version before ("… covers signatures of its change set that do not suffice:
    …").
  - `RoleSignature.changeSetSignatures`, `Commit.namesChangeSetSignatures`, `Commit.namedChangeSetSignatures` and
    `Commit.coversEveryChangeSetSignature` are new.
  - `tests/commitSignatureV2.test.ts` checks the vector of section 6 byte for byte: the leader's signature naming
    alpha and gamma verifies, whether the commit holds the signature of beta or not.
- The vectors of WWCPPOIConformanceTests `a59c598` for `commitSignature/v2`:
  - `poi-specification.json` has the leader signature of section 6 (`spec-6-signature-8`).
  - `poi-histories.json` has 11 replays of co-signing (`cosigning-*`).

  `cosigning-v1-takes-no-more` does not apply to this library, as it takes the same commit a second time. The others
  pass as `a860f37` has them, every refusal in the words of both.
- `poi-lifecycle.json` of WWCPPOIConformanceTests `fa7815e`: five epoch recoveries bound by the signature algorithms of
  their new epoch (14.14, invariant 4; WWCP_POI `de772bf`). `verifyEpochRecovery` already refused and counted them so,
  in the same words.
- `poi-lifecycle.json` of WWCPPOIConformanceTests `4347256`: two epoch recoveries to a new epoch whose profiles leave
  `signatureAlgorithms` out. The genesis identified over them as WWCP_POI3 writes them, with `[]`, is taken. The one
  identified over them as given is refused ("The commit identification '…' is not the one of its content, '…'!"). Both
  pass as `92eb108` has them.
- `poi-histories.json` of WWCPPOIConformanceTests `7e88325`: the first checkpoint of an epoch naming the epoch before
  with its `@context` (11.3). Identified over it as given, it is refused ("The checkpoint identification '…' is not the
  one of its content, '…'!"); identified and signed over `{ epoch, checkpointId, eTags }`, it is taken. Both pass as
  `1c6aaf9` has them.
- **Breaking:** an epoch recovery needs the quorum of the operator at its anchor and at its genesis (14.14, invariants
  2 and 3), as WWCP_POI `bee7578` has it. Before, two witnesses alone could choose the anchor, the content the new
  epoch starts with and its holders, where no holder survived. `verifyEpochRecovery` now asks:
  - `anchorVersion` and `recoveryVersion`, both: "Epoch recovery requires both anchorVersion and recoveryVersion!". So
    the check that only the operator changed always runs, and `contentPreserved` is always `true`.
  - `roamingNetworkOperator` signatures of at least `minConsensus` holders of the pre-loss trust anchor on the anchor
    checkpoint, by signing keys `anchorVersion` certifies for their identity keys, valid at their `signedAt`, for
    signing as a party, besides the witness signatures. A signature that does not count is passed over: "Anchor
    checkpoint carries roamingNetworkOperator signatures of N holder(s) of the pre-loss trust anchor, requiring M!".
  - such signatures of at least `newAnchor.minConsensus` holders of `newAnchor` on the recovery genesis, by signing keys
    `newOperator` certifies, in algorithms `newEpoch` accepts: "Recovery genesis carries roamingNetworkOperator
    signatures of N holder(s) of newAnchor, requiring M!". Here every such signature must count, or the recovery is
    refused: "Invalid roamingNetworkOperator signature of the recovery genesis by '…': …!".

  The messages "anchorVersion does not match anchorCheckpoint ETags!" and "recoveryVersion does not match
  recoveryGenesis ETags!" are now those of WWCP_POI3.
- **Breaking:** `EpochRecovery.parse` refuses a `newOperator` whose `keyStatement` or `signingKeyCertificates` are signed
  in an algorithm `newEpoch` does not accept (14.14, invariant 1), as WWCP_POI `943a2ba` has it: "Epoch recovery
  newOperator keyStatement signature algorithm '…' is not permitted by newEpoch!" and "Epoch recovery newOperator
  certificate of the signing key '…' algorithm '…' is not permitted by newEpoch!".
- **Breaking:** a checkpoint evidence record counts only signatures in algorithms the verifier accepts (14.13), as
  WWCP_POI `183f5f3` has it. A record outlives the classical algorithms it was made against, and once they are broken
  anybody could make a classical signature.
  - Its `signatureAlgorithms` name a post-quantum algorithm, or it is refused: "Checkpoint evidence record
    signatureAlgorithms must name a post-quantum algorithm (ML-DSA-44, ML-DSA-44-Ed25519, ML-DSA-65, ML-DSA-87)!".
  - `CheckpointEvidencePolicy.acceptedAlgorithms` names the algorithms the verifier counts, by default
    `CHECKPOINT_EVIDENCE_DEFAULT_ACCEPTED_ALGORITHMS`, ML-DSA-65 and ML-DSA-87. For the quorum of the operator and for
    witnesses alike, a signature in another algorithm is passed over. A record naming none of them is refused:
    "Checkpoint evidence record accepts none of the signature algorithms of the verifier (…)!".
  - A verifier may accept classical algorithms explicitly; the record then proves no more than they do.
  - `CHECKPOINT_EVIDENCE_POST_QUANTUM_ALGORITHMS` is new.

  `tests/lifecycle.test.ts` checks all three rules. Its evidence records name ML-DSA-65 and are verified accepting
  Ed25519 explicitly, besides a witness signing with ML-DSA-65. Its recovery genesis is signed by Alpha and Gamma.
- `poi-lifecycle.json` of WWCPPOIConformanceTests `04acfc2`, made under these three rules: evidence records signed in
  ML-DSA-65 and ML-DSA-87, recoveries whose genesis Alpha and Gamma sign. Six new evidence vectors check the accepted
  algorithms, explicitly classical ones included. Ten new recovery vectors check the missing versions, the
  algorithms of `newOperator` and the quorums at the anchor and the genesis. `lifecycle-recovery-lightweight-without-versions`
  is retired. Every refusal passes in the words of WWCP_POI3; the harness gives the `acceptedAlgorithms` of a case to
  the policy.
- `EpochRecovery.parse`, `verifyEpochRecovery`, `CheckpointEvidenceRecord.parse` and `verifyCheckpointEvidenceRecord`
  check in the order and refuse in the words of WWCP_POI3 (`183f5f3`), also where the TS port had its own before. For
  example, "Checkpoint evidence record hashAlgorithm must be sha384 or sha512!", "Invalid sourceEpoch / targetEpoch in
  checkpoint evidence record!", "Epoch recovery is signed by N trusted witness organization(s), requiring M!" and
  "Invalid witness signature on epoch recovery!". Several checks of one part give one message, as in C#:
  - the fields of an epoch recovery's `newAnchor`, of a surviving holder signature or of a witness signature, and of a
    checkpoint evidence entry or signature;
  - a covered checkpoint that differs from its evidence entry in network, epoch, sequence, commit, ETags or digest:
    "Checkpoint '…' fullCheckpointDigest mismatch in checkpoint evidence record!". One the record does not cover:
    "Checkpoint '…' is not bound in this checkpoint evidence record!".

  An epoch recovery checks `newOperator` before its `reason` and window, as WWCP_POI3 does. A checkpoint evidence record
  reads signatures of any role and of any algorithm, with a `signer` of at most 128 characters. A signature in an
  algorithm its `signatureAlgorithms` do not name is passed over when verifying, not refused when parsing.
- **Breaking:** the `certificateChain` of a measurement public key follows fixed X.509 rules (14.1), as WWCP_POI
  `bab34e7` has them, in its order and words:
  - It holds at most 4 certificates (`MAX_CERTIFICATE_CHAIN_LENGTH`), each once.
  - Each certificate is X.509 v3, names one signature algorithm inside and outside its TBSCertificate and no extension
    twice. It marks no extension critical but basicConstraints, keyUsage, extendedKeyUsage, subjectAltName and the key
    identifiers.
  - The end-entity certificate is no CA, and a critical extendedKeyUsage of it allows anyExtendedKeyUsage.
  - A CA's pathLenConstraint counts the intermediate CAs below it that are not self-issued.
  - Each certificate is signed with ecdsa-with-SHA2, sha2WithRSAEncryption, RSASSA-PSS of SHA-2 with MGF1 of the same
    hash, EdDSA or ML-DSA, by a key of an algorithm the verifier accepts:
    `ParseMeasurementPublicKeyOptions.acceptedCertificateAlgorithms`, also of `VerifyMeterKeyRequest` and of the request
    of `verifyHistoricalMeterEvidence`. By default `DEFAULT_ACCEPTED_CERTIFICATE_ALGORITHMS`: EC P-256/384/521,
    brainpool P256r1/P384r1/P512r1, Ed25519, Ed448, ML-DSA-44/65/87, and `RSA` of at least 2048 bits
    (`MIN_RSA_MODULUS_BITS`).
  - A caller-trusted CA issuing the chain obeys the same rules: "The caller-trusted CA certificate issuing the
    measurement certificate chain …".

  A chain breaking a rule of its structure is refused as `invalid-key`. One whose signature algorithms or signing keys
  break them is refused as `untrusted-certificate`, also for a caller-trusted CA. `tests/meterCertificateChainRules.test.ts`
  checks every rule with certificates it builds, as `MeterCertificateChainRuleTests` of WWCP_POI does.
- WWCP_POI `f6332a9` gives words to a server that does not hold the version the change set of its head applies to, as
  after a snapshot: it takes no further signatures of that change set. `History` takes no further signatures of a commit
  it holds, and checks a commit's signatures naming signatures of its change set only on the version it holds before
  it, so it has no such case.
- More refusals in the words of WWCP_POI3, where the vectors of WWCPPOIConformanceTests kept words of the TS port
  apart. All 25 such vectors now take the words of WWCP_POI3 too: 23 as WWCP_POI3 had them, the last 2 (a trust
  anchor of another QR code version, a QI-Digital number beyond Int64) in words WWCP_POI `07549ac` gives both.

  The words, by part:
  - Attestations (8.5): `Attestation.parse` checks in the order of `RoamingNetworkAttestation.TryParse`. It also
    refuses what WWCP_POI3 refuses and the TS port took before: a `commitId` of other than 64, 96 or 128 lowercase hex
    digits, and a `subject` other than `{ entityType, entityId, digest }`, its digest in lowercase hex of the hash
    algorithm of the ETag. A snapshot and a proof name the attestation they cannot read by its index:
    "Invalid attestation 2 of the snapshot: …".
  - Ownership of a change set (10.2): `applyChangeSet` checks change by change, as `TryCheckOwners` does:
    - the signatures of the owners of a change, then the change of its parties, then the proof of possession of each
      identity key it enters anew: "Change 0: … needs a signature by the new identity key '…' of the
      ChargingStationOperator 'DE*GEF', as the proof that it holds it!";
    - a signature of an unknown key: "Signature 0: the key '…' is no key of a party of the roaming network 'rn1'!".
  - Status and price statements (12.6, 14.11):
    - "Missing or invalid operational status of the ChargingStation status statement!";
    - "A status statement is not valid before it was signed!";
    - "The digest of the statement before must be 64 lowercase hexadecimal digits!", then "A price statement names the
      digest of the one before it, unless it is the first one of its entity!";
    - a split view by the entity as WWCP_POI3 writes it;
    - "Status statement '…' was signed after checkpoint '…' was created!";
    - a revoked signing key with the time of its revocation in .NET's round-trip form, "…+00:00".
  - Archive segments (14.12): "Archive segment base must carry either roamingNetwork or prunedRoamingNetwork!" and
    "Redacted commit '…' must omit changeSet and signatures!".
  - ETags and checkpoints:
    - "Unsupported ETag hash algorithm." and "A sha256 digest requires 64 lowercase hexadecimal digits.";
    - a checkpoint without its epoch: "Missing or invalid 'epoch'!", and of epoch 0: "Invalid epoch!".
  - Measurement keys (14.1): every refusal of `parseMeasurementPublicKey` and `verifyMeterKey` ends with "!" and has the
    words of `VerifyMeterKeyBinding`. For example:
    - "A measurement public key is a JSON object with an @id and a key!";
    - "The SHA-256 of the measurement SubjectPublicKeyInfo does not match its @id!";
    - "The measurement COSE key is invalid: 90 unexpected trailing byte(s) after the CBOR data item!";
    - "Unsupported or malformed OKP COSE measurement key!";
    - "Invalid ML-DSA-65 measurement public key length (1951 != 1952)!";
    - "The certificate 2 of the measurement public key must be DER encoded!";
    - "A caller-trusted CA certificate must be canonical Base64!".
- **Breaking:** `verifyTrustList` (13.4) and `verifyEpochRecovery` (14.14, invariant 1) take the time they verify at,
  as WWCP_POI `94d6e68` has them. Without one, an expired list or recovery verified forever.
  - `VerifyTrustListOptions.at` and `EpochRecoveryPolicy.at` are required. `signedAt` ≤ `at` ≤ `validUntil` is always
    checked.
  - An application that accepted a list of the same curator before must give the state of the last one it accepted
    as `previous` (13.4).
  - `POIClient.trustList` gives the current time, as before, when it is given none.
- **Breaking:** `VerifiedEpochRecovery` no longer has `contentPreserved`, as WWCP_POI `d025137` has it. It was always
  `true`: a recovery that verifies changes nothing but the operator (14.14, point 3).
- A caller-trusted CA certificate is read for a repeated extension before it is parsed, as WWCP_POI `d6252bb` does:
  "A caller-trusted CA certificate repeats the extension '2.5.29.15'!" (`untrusted-certificate`).
- The vectors of WWCPPOIConformanceTests `a556e50`: `meterKey-cert-anchor-repeated-extension`, and the recoveries of
  `poi-lifecycle.json` without `contentPreserved`.
- Merges (5.3), as WWCP_POI3 calculates them (`src/history/merge.ts`, `tests/mergesAndTemplates.test.ts`):
  - `tryMergeCommits` and `tryMergeVersions` merge two commits deterministically over their merge base
    (`resolveMergeBase`, `commonAncestryOf`). Several common ancestors give a virtual merge base, its conflicts marked
    with `@conflict` (`CONFLICT_MARKER_PROPERTY`, `MERGE_CONFLICT_CONTEXT`). Arrays are merged element by element.
    Preconditions broken by the other branch and keys the other branch revoked are conflicts (`MergeConflict`,
    `MergeConflictKind`, `mergeConflictToJSON`). `mergeChangeSetId` identifies the merge change set.
  - `Commit.merge` builds the unsigned merge commit of two commits: its parents in canonical commit order, its revision
    one above the higher one, its change set embedded without `@context` and `signatures`. `Commit.isMerge` says
    whether a commit has two parents. `Commit.withSignatures` adds signatures to a commit, each once.
  - `selectCanonicalHead` takes a merge commit only if it is the merge of its parents, and refuses a signed merge
    change set: "The change set of the merge commit '…' is signed, which the change set of a merge never is!".
- **Breaking:** `History` holds branches (5.3), as `TryAppend` of WWCP_POI3 does:
  - `append` takes a commit on any version it holds, and a merge commit of two of them. It no longer refuses a commit
    that does not follow the head ("The commit '…' does not follow the head '…' of this history!"). It refuses one
    whose parent it does not hold: "The parent '…' of the commit '…' is unknown here!". It also refuses a change set
    committed before: "The change set '…' was committed already!".
  - After each commit, `append` merges the tips that do not conflict. `appendAll` takes a batch of commits in their
    order and merges the tips once, at the end.
  - `tips` gives the tips, in quorum-anchored canonical commit order. `head` is the first of them. `conflicts` gives
    the conflicts of the tips that were not merged.
  - A merge commit is refused if its parents are not in canonical commit order, if one is an ancestor of the other, if
    they conflict, or if it is not their merge.
- **Breaking:** signatures of a commit naming signatures of its change set (`commitSignature/v2`, 5.4):
  - A signature of a genesis or a merge commit must not name `changeSetSignatures`: "A signature of a genesis commit
    must not name the property 'changeSetSignatures'!", or "… of a merge commit …".
  - The root of a history, and of `selectCanonicalHead`, refuses a commit signature naming none of the signatures of
    its change set: "The signature of the commit '…' by … covers signatures of its change set that do not suffice: no
    signature of the change set is named!".
  - `selectCanonicalHead` refuses a commit signature whose named signatures do not suffice for the owners of the change
    set, and counts no such signature for a quorum.
  - `sameRoleSignature` also compares the `changeSetSignatures` two signatures name.
- Effective members (9.2): `effectiveParkingOperator` and `effectiveGridOperator` calculate the parking spaces and the
  energy meters of grid connection points that take templates. Before, they were refused: "… takes properties of
  templates, which this library does not calculate yet!". The effective members are now complete.
- A root snapshot may name `keyStatements`.
- **Breaking:** measurement certificate chains (14.1):
  - A `certificateChain` of one certificate needs its issuing CA in `trustedCertificates`: "A certificateChain of one
    certificate has no issuing CA certificate in the chain or in trustedCertificates!" (`untrusted-certificate`).
  - A basicConstraints extension is read as DER: a `cA` of FALSE written out, a `pathLenConstraint` without `cA`,
    negative or beyond Int32, or anything further is refused: "The certificate … has an invalid basicConstraints
    extension!". A keyUsage that cannot be read: "… has an invalid keyUsage extension!".
- **Breaking:** `verifyCheckpointEvidenceRecord`, given a bare `TrustAnchor` and no `policy.at`, verifies at the current
  time, as `CheckpointEvidenceRecord.TryVerify` does. Before, it checked no time then: a record created in the future
  and signatures signed after the time of evaluation counted.
- `TrustList.parse` measures a JSON object by its canonical JSON, not by its pretty form, against
  `MAX_TRUST_LIST_SIZE`, and a text only once. `TrustTransition.parse` also takes a text, of at most 2 MiB.
- The vectors of WWCPPOIConformanceTests `c5a0180`: merges, effective templates, X.509 chains and
  `commitSignature/v2`, in `poi-histories.json`, `poi-refusals.json`, `poi-verifier.json` and
  `chargy/POIPrices/meter-certificate-chains.json`.

  Achim's WP 5.1 (`d45fab6`).
- `Commit.parse` reads the change set of a commit before it checks the identification of the commit, as
  `RoamingNetworkCommit.TryParse` does. A change set it cannot read is refused in its own words, after "Invalid change
  set: ". For example: "Invalid change set: A change set must not name the property 'note'!". Before, it was refused
  as a commit identified over another content, and with "Invalid change set of the commit '…': ". Nothing is taken or
  refused that was not before. The 5 `*-commit-as-written` vectors of `poi-histories.json` now take the words of
  WWCP_POI3 too.
- `poi-histories.json` of WWCPPOIConformanceTests `985a2c7`: the 5 `*-commit-as-written` vectors have one reason, in
  the words of WWCP_POI3. `merge-refused-conflicting-branches` is checked against `batch-conflicting-branches`, which
  holds the same branches without the merge commit.
- `poi-histories.json` of WWCPPOIConformanceTests `3ae34bc`: `merge-refused-conflicting-branches` names the conflict,
  "merges conflicting commits: Both versions changed 'homepage' of the ChargingStationOperator 'DE*GEF' differently!".
  The generator calculates the merges of `history-merges` itself now. Its merge commits are the same as before.
- `poi-histories.json` of WWCPPOIConformanceTests `18aa6d6`: `merge-refused-key-removed-on-the-other-branch` and
  `merge-refused-key-expired-on-the-other-branch`. A change set signed by a key the other branch removed, or let
  expire, conflicts in the merge (5.3).
- The last 2 refusals in words of the TS port now have words both share, as WWCP_POI `07549ac` gives them:
  - A trust anchor whose text starts with the QR code prefix of another version, `WWCP/TA-1:`, is said to be one:
    "A trust anchor of another version, 'WWCP/TA-1:', is not read: its QR code starts with 'WWCP/TA-2:'!". The prefix
    is compared with its case, after the text is trimmed. Any text neither `WWCP/TA-2:` nor an http(s) URL gets the
    sentence it got before.
  - A number of a QI-Digital quantity that is a whole number beyond Int64 is refused where it is read, however it is
    written, with its plain digits: "The coverage factor 9223372036854775808 is beyond the whole numbers WWCP_POI holds
    (Int64)!". `9223372036854775808.0` and `9.223372036854775808E18` are refused so too. Before, the document was read
    and its signature refused with "Value was either too large or too small for an Int64.". A whole number of 30
    digits gets this sentence, not "… is out of range!".
  - Written again, a whole number beyond Int64 is written as it is, as `POIJSON.Number` writes it, no longer refused.

  The vectors of WWCPPOIConformanceTests `5e3b49c` give both one reason, so no vector keeps words of the TS port.
- `src/index.ts` names what it exports, also of the verifiers it exported with `export *` before. What builds a proof
  of absence or an evidence record, or gives the bytes to sign one, is no longer public: `buildAbsenceProof`,
  `boundingIndicesOf`, `buildCheckpointEvidenceContent`, `checkpointEvidenceSigningBytes`,
  `epochRecoverySurvivingHolderSigningBytes` and `epochRecoveryWitnessSigningBytes`. They came after 0.6.0, so no
  release had them. `redactArchiveSegment` stays public, as a holder of an archive may have to redact it.
- `POIClient` waits for each document at most `timeout` milliseconds (`DEFAULT_TIMEOUT`, 30 s) and reads at most
  `maxResponseSize` bytes of it (`DEFAULT_MAX_RESPONSE_SIZE`, 16 MiB) before parsing it: by its `Content-Length`, its
  `body` or its text. It refuses a `Content-Type` that is not JSON. A server failing either is passed over like one
  that does not answer. `POIClientOptions` names these options, and `POIClient.trustList` takes them too.
- `POIClient.trustList` reads no more than 2 MiB (`MAX_TRUST_LIST_SIZE`) and verifies the text as it came, so the limit
  holds for what the curator signed, not for a reserialization of it.
- `POIClient` asks no further server once the caller's `signal` aborts, and throws the reason of the abort. Before, the
  abort was reported as a server failing ("No server … verifies").
- `Fetch` may give the `headers` and `body` of its answer; a `fetch` giving only `ok`, `status` and `text()` still serves.
- `verifyArchiveSegment` says what it does not do: it does not verify the checkpoints it is given, and it counts every
  archived batch of statements, also of a checkpoint not given, whose root it could not check, as WWCP_POI3 does.

  Found by a review of WWCPPOIConformanceTests.
- For development, ESLint 10.16.0, globals 17.15.0, Playwright 1.65.2 and Vite 8.4.1, and beneath ESLint cross-spawn
  7.1.2 and minimatch 11.0.10, which close the advisories `npm audit` named for them. TypeScript stays at 6.0:
  typescript-eslint 8.74.0 still requires a version below 6.1. What the package depends on is unchanged.
- `@vanaheimr/cose` ^0.16.1, with `@noble/post-quantum` 0.8.0 beneath it, so that `@noble/curves` and `@noble/hashes`
  are each there once, at 2.5.0: ML-DSA signs and verifies several times faster. Ed25519 signatures are verified as
  RFC 8032 says, no longer by the laxer rules of ZIP-215: a public key or an R not encoded canonically, and a public
  key of small order, are refused, as Styx refuses them for WWCP_POI3. No signature of an RFC 8032 signer is affected.
  `@vanaheimr/metrological-cbor` stays at ^0.12.0.
- For development, typescript-eslint 8.75.0 and Vite 8.4.2. TypeScript stays at 6.0: typescript-eslint 8.75.0 still
  requires a version below 6.1, while TypeScript 7.0.2 is out.

### Migration

- **Histories branch.** `History.append` takes a commit on any version it holds, and a merge commit of two of them,
  and merges the tips that do not conflict after each commit (5.3). It no longer refuses a commit that does not follow
  the head, "The commit '…' does not follow the head '…' of this history!", nor every merge, as 0.6.0 did. `head` is
  the first of `tips`, in quorum-anchored canonical commit order; `conflicts` gives what could not be merged. An
  application that relied on the refusal of a competing commit checks `tips` and `conflicts` instead. New refusals: a
  parent it does not hold, a change set committed before, and a merge commit that is not the merge of its parents.
- **Commits are read as WWCP_POI3 reads them.** Their change set is read before their identification is checked: a
  change set that can not be read is refused as "Invalid change set: …", no longer as "Invalid change set of the commit
  '…': …" or as a commit identified over another content. A signature of a commit may name the signatures of its change
  set it covers (`commitSignature/v2`, 5.4); one of a genesis or of a merge commit must not, and the root of a history
  refuses a signature whose `changeSetSignatures` is empty.
- **Epochs are identified as WWCP_POI3 writes them.** A genesis or final checkpoint identified over profiles as given,
  leaving out `signatureAlgorithms`, which 0.6.0 took, is refused; `EpochProfiles` keeps the algorithms in their order,
  and `sameEpoch` compares profiles as written. The first checkpoint of an epoch names the epoch before as
  `{ epoch, checkpointId, eTags }`: one identified over it with its `@context`, which 0.6.0 took, is refused, and what
  else it names is passed over, where 0.6.0 refused it.
- **Attestations:** a `commitId` of other than 64, 96 or 128 lowercase hex digits, and a `subject` other than
  `{ entityType, entityId, digest }`, which 0.6.0 took, are refused, as WWCP_POI3 refuses them.
- **Measurement keys:** every refusal of `parseMeasurementPublicKey` and `verifyMeterKey` is in the words of
  WWCP_POI3, ending with "!". `VerifiedMeterKeyBinding` carries its `meterSource`: bindings of the same meter and key
  from different sources are different identities. `verifyHistoricalMeterEvidence` also refuses a key whose certificate
  thumbprint is revoked.
- **Charging sessions:** `SessionPriceVerification.customerConsent` is a `CustomerConsentStatus`, no longer the literal
  `'not-proven'`.
- **QI-Digital:** a number of a quantity that is a whole number beyond Int64 is refused where the document is read,
  "The coverage factor … is beyond the whole numbers WWCP_POI holds (Int64)!". 0.6.0 read the document and refused its
  signature with "Value was either too large or too small for an Int64.".
- **Trust anchors:** a text with the QR code prefix of another version is refused as one, "A trust anchor of another
  version, 'WWCP/TA-1:', is not read: …".
- **Ed25519** signatures are verified as RFC 8032 says (`@vanaheimr/cose` 0.16), no longer by ZIP-215: a public key or
  R not encoded canonically, and a public key of small order, are refused. No signature of an RFC 8032 signer is
  affected.
- **`POIClient`** waits at most `timeout` (30 s) for a document, reads at most `maxResponseSize` (16 MiB) of it and
  refuses a `Content-Type` that is not JSON; a server failing so is passed over. When the caller's `signal` aborts, it
  throws the reason of the abort, no longer "No server … verifies".
- **Words:** many refusals take the words of WWCP_POI3, of ownership, price statements, ETags, checkpoints and the
  reading of changes among them (see the entries above). Code or tests matching the messages of 0.6.0 may have to
  follow them; no verdict changes by its words alone.
- The API is that of 0.6.0 and more: nothing removed. What 0.6.0 exported with `export *` is named in `src/index.ts`.
- The dependencies are `@vanaheimr/cose` ^0.16.1, where 0.6.0 had ^0.15.0, with `@noble/post-quantum` 0.8.0 and
  `@noble/curves` and `@noble/hashes` 2.5.0 beneath it, and `@vanaheimr/metrological-cbor` ^0.12.0. The minimum runtime
  remains Node 22.18, and the package remains ESM-only. The package is 5.5 MB unpacked, where 0.6.0 was 4.0 MB.

## 0.6.0 (2026-11-27)

Who states a certificate is read with it, and a key statement may carry signatures of identity keys it names no
longer: a certificate naming another than the roaming network operator in the place of its conformity assessment body
is refused where it is read, of a version and at the change of a change set that names it; a signature of a key
statement by a key neither the statement names nor the verifier was given is passed over, so that the statements of an
operator, one after the other, lead on where a holder leaves or a key is replaced. Both are probed against WWCP_POI3
at `464e712`, and the vectors of WWCPPOIConformanceTests `02dd7e1` hold, none deviating, on the run of WWCP_POI
`c94c762`. See [Migration](#migration) before upgrading: versions 0.5.0 took are refused, key statements it refused
are taken, and the words of some refusals change.

- WWCP_POI `5219653` ported: a key statement may carry signatures of identity keys it names no longer
  (SPECIFICATION.md 8.6), of a holder that leaves or of a key replaced by one of another holder. A signature by a key
  neither the statement names nor the verifier was given is passed over and counts for no holder, in
  `KeyStatement.verify`, `verifyHolders`, `verifyRequiring` and `verifyChain`, where a version embeds the statement and
  in `TrustContext.evaluate`, whose `trustedHolderCount` counts only signatures it verified. 0.5.0 refused such a
  statement, "The identity key '…' that signed the key statement is not given!", and `TrustContext.evaluate` gave its
  signatures as invalid, "The public key of a signer was not provided": both are gone. Followed after the statement
  before (`verifyChain`), which gives the key, such a signature is what leads from the keys trusted to the new ones.
  Nothing 0.5.0 took is refused. Of the 17 commits of WWCP_POI after `c1b641b`, up to `464e712`, this is the one that
  changes what a verifier takes; the others are of its servers, its examples and its tests.
  Probed against WWCP_POI3 at `464e712`: 68 results of `TryVerify`, `TryVerifyChain` and
  `RoamingNetworkTrustContext.Evaluate` on 14 key statements of holders joining, leaving and replaced, signed also by
  those that left and by somebody else, the same verdict, words and holders for each, where 0.5.0 differed in 35; nine
  versions of QA whose key statement carries such signatures (`RoamingNetwork.TryParse`), the same for each.
  `tests/keyStatementSuccession.test.ts`.

- The frozen run is `csharp-c94c762` (WWCP_POI `c94c762`, Hermod `c46c8045`, Styx `ff807a46`), AT
  `2026-11-27T01:29:00.000Z`, made by WWCPPOIConformanceTests (`02dd7e1`), with `poi-trust.json`,
  `poi-history.json`, `poi-histories.json`, `poi-refusals.json`, `poi-qidigital.json` and `poi-evtaler.json` of
  it, vendored byte for byte: the same 75 files as `csharp-c1b641b`, made anew, with new keys. Its output also tries
  what it took if GammaOrg left again; QA stays at revision 2. New in its content is what example A15 of WWCP_POI
  `c94c762` changes, in revision 10 of epoch 2, whose head stays revision 11: DE*GEF names where it is asked for
  offers, `offersURL` of its EV Taler merchant, and its web payment pages, `webPaymentURL` of the operator and of
  its charging pool P1. WWCP_POI3 is unchanged since `039303b`, of which the run before this one was
  (`csharp-039303b`, WWCPPOIConformanceTests `a50bc7e`), never part of a release.
  - Two lists new to `tests/conformance.test.ts`, 34 vectors: `keyStatementChains` of `poi-trust.json`, 29 chains of
    key statements against identity keys trusted per holder, taken with the holder of every key trusted then or
    refused in the words of WWCP_POI3 (`KeyStatement.parseChain`, `KeyStatement.verifyChain`), among them a holder
    leaving, the statement signed and decided by the one leaving, and a signer the statement does not name, alone and
    given; and `keyStatementChains` of `poi-history.json`, 5, of `QA-keyStatements.json` against the trust anchors
    of the run. D19 of WWCPPOIConformanceTests is gone with the port above.
  - Four vectors of who states a certificate, D20 of WWCPPOIConformanceTests, gone with the change below: three
    versions of QA in `poi-refusals.json`, a certificate stated by its body, by the roaming network operator in
    another case and by no text, and in `poi-histories.json` a change set of the roaming network operator whose
    second certificate names its body, refused at that change. All 1031 vectors hold, none deviating.
  - The values of the tests are those of this run. Checked against WWCP_POI3 at `464e712`, which is `c94c762` but
    for its workflows and example A15: the 571 change sets the tests apply to 60 versions
    (`TryApplyPendingChangeSet`), the same verdict and words for 516, among them every one of the 237 taken, with
    its after ETags; the others are those refused for their signatures or owners, which that probe does not check,
    and the words of an ETag that differs, which this library names and WWCP_POI3 does not. And the 898 versions the
    tests read (`RoamingNetwork.TryParse`), the same verdict, words and ETags for 854, among them every one of the
    179 taken but four with numbers the probe reads as doubles; the others quote JSON the probe wrote
    in another order of its properties, or end with a "(Parameter 'Text')" of the older Hermod of the probe.

- A certificate names who states it, `statedBy`, as WWCP_POI3 reads it, when the certificate is read: none, for its
  conformity assessment body, or `roamingNetworkOperator` (4.1). **A version naming another, which was taken, is
  refused**: "The certificate '…' is stated by its conformity assessment body, or by the roaming network operator in
  its place, 'roamingNetworkOperator', not by '…'!", also in another case, untrimmed or empty; one that is no text,
  "statedBy: expected a string.". A change set is refused so at the change after which a certificate names another,
  "Change N: …", where it was refused after its last change without naming one, and so before a certificate of a
  change before it that names none where it must name the roaming network operator. Probed against WWCP_POI3 at
  `464e712`: 11 versions and 17 change sets of QA, the same verdict and words for each, where the library before
  differed in 25. `tests/certificateStatedBy.test.ts`.

- For development, Vitest 5.1.2, Vite 8.4.0 (Rolldown 1.3.4), ESLint 10.15.0, typescript-eslint 8.74.0, Playwright 1.65.1
  and @types/node 26.6.11, and the dependencies beneath them as far as their ranges allow. TypeScript stays at 6.0:
  typescript-eslint 8.74.0 still requires a version below 6.1. What the package depends on is unchanged.

### Migration

- A certificate names who states it, `statedBy`, only as `roamingNetworkOperator`, or not at all, for its conformity
  assessment body: a version whose certificate names another, also the identification of its body,
  `roamingNetworkOperator` in another case, untrimmed or empty, which 0.5.0 took, is refused, "The certificate '…' is
  stated by its conformity assessment body, or by the roaming network operator in its place,
  'roamingNetworkOperator', not by '…'!", and one that is no text, "statedBy: expected a string."; producers leave it
  out for the body.
- A change set giving a certificate such a `statedBy` is refused at the change after which the certificate names it,
  in the same words after "Change N: ", where 0.5.0 refused it after its last change without naming one, and so before a
  certificate of a change before it that names none where it must name the roaming network operator.
- A signature of a key statement by a key neither the statement names nor the verifier was given is passed over and
  counts for no holder: such a statement, which 0.5.0 refused, "The identity key '…' that signed the key statement is
  not given!", is taken where the signatures of the keys known reach the quorum, and refused in the words of the
  quorum where they do not. `TrustContext.evaluate` no longer gives such a signature as invalid, "The public key of a
  signer was not provided"; its `signedBy` and `trustedHolderCount` are of the signatures it verified. Nothing 0.5.0
  took of a key statement is refused.
- The API is that of 0.5.0: nothing new, nothing removed.
- The dependencies are those of 0.5.0, `@vanaheimr/cose` ^0.15.0 and `@vanaheimr/metrological-cbor` ^0.12.0. The
  minimum runtime remains Node 22.18, and the package remains ESM-only. The package is 4.0 MB unpacked, as 0.5.0
  was.


## 0.5.0 (2026-11-17)

The holders of the keys of a roaming network operator join and leave, and a roaming network names where its copies are:
the quorum of its operator fits its keys in every version, not between the changes of one change set, so a second
holder joins the only one in one change set; a roaming network names the URLs of its copies (`urls`), part of its
content; and the key statements of its operator, one after the other, lead from the identity keys of an old trust
anchor to the keys of today (`KeyStatement.verifyChain`). Each of them is probed against WWCP_POI3 at `c1b641b`, what
differs named below, and the vectors of WWCPPOIConformanceTests `d8c91dd` hold, none deviating, on the run of WWCP_POI
`c1b641b`. See [Migration](#migration) before upgrading: versions 0.4.0 took are refused, versions and change sets it
refused are taken, and the words of some refusals change.

- WWCP_POI `c1b641b` ported: the holders of a roaming network operator join and leave one by one, a roaming network
  names the URLs of its copies, and the key statements of its operator one after the other lead from an old trust
  anchor to the keys of today.
  - **The quorum of a roaming network operator fits its keys in every version, not between the changes of one change
    set** (SPECIFICATION.md 4.1, "Holders joining and leaving"): a change set changes its keys and its `minConsensus`
    one by one, e.g. a second holder joining the only one. A change set is authorized by the version before, as
    before. A version after a change set whose quorum does not fit its keys is refused in the words of the quorum
    alone, without "Change N:" and without "The given JSON representation of a roaming network operator is
    invalid:", before what the roaming network refuses of its key statement. This changes a refusal 0.4.0 gave: of
    `minConsensus` 9 it was "Change 0: The given JSON representation of a roaming network operator is invalid: The
    minConsensus 9 …", it is "The minConsensus 9 of the roaming network operator 'OCC' needs signing keys of as many
    holders, not of 3!". A quorum of one is written as none: an `UpdateProperty` of `minConsensus` to 1 is refused
    ("… is given as '1', which the content does not hold at all!"), it is removed; a version writing
    `"minConsensus": 1` is refused as not written as the content holds it.
  - **`urls` of a roaming network** (section 2): the URLs of its copies, `~/RNs/{RN_Id}` at every server holding
    it, part of its content and so of its ETags; `RoamingNetwork.urls`. An array of 1 to 16 absolute https URLs of
    this roaming network, each at most 512 characters and once, without user information, a query, a fragment or a
    trailing slash, in their order; read and refused in the words and the order of WWCP_POI3
    (`POINetworkURLs`), held as Hermod writes a URL. Owned by the roaming network operator, changed as a whole
    (`UpdateProperty`, `RemoveProperty`), not element by element. 0.4.0 refused a version naming `urls` as not
    written as the content holds it.
  - **`KeyStatement.verifyChain(keyStatements, trustedHolders, { minConsensus, at, otherIdentityKeys })`**
    (section 8.6, `TryVerifyChain` of WWCP_POI3, in its words) verifies the key statements of one roaming network
    operator, the oldest first, as `GET ~/RNs/{RN_Id}/keyStatements` gives them
    (`KeyStatement.parseChain` reads `{ "keyStatements": [ … ] }`): those before the first one verified as a
    single one is are passed over; every one after it is of the same roaming network and operator, signed not before
    the one it follows and while that was valid, by identity keys that one names of as many of its holders as its
    `minConsensus` requires, and by its own quorum; the last one valid at `at`. It returns the last statement
    and the holder of each of its identity keys, or throws. `KeyStatement.verifyRequiring` is the check of one
    statement with the number of holders given.
  - **`OperatorTrust.followedBy`** asks the quorum trusted before of a later key statement, no longer the larger of
    it and the quorum of the later statement, which the holders known before could not give where a holder joins: a
    version is refused whose key statement its own quorum did not sign.
  - Probed against WWCP_POI3 at `c1b641b`: 41 versions of QA with other `urls` and quorums
    (`RoamingNetwork.TryParse`), the same verdict and words for each; 65 change sets of `urls`, of the quorum
    and of holders joining and leaving (`TryApplyPendingChangeSet`), the same for 64, the one left a line ending
    within the JSON it names; the 282 change sets the tests of changes apply, the same for each but the one the probe
    does not check the signatures of; the ETags of the 20 networks of the EV Taler tests, the same.

- The frozen run is `csharp-c1b641b` (WWCP_POI `c1b641b`, Hermod `a58a53af`, Styx `a6b9f9fb`), AT
  `2026-11-16T20:31:00.000Z`, made by WWCPPOIConformanceTests (`21be7d4`), with `poi-history.json`,
  `poi-refusals.json`, `poi-qidigital.json` and `poi-evtaler.json` of it, vendored byte for byte. Example A1
  begins with AlphaOrg alone (revision 0, the genesis, checked against `QA-trustAnchor-revision0.txt`), then BetaOrg
  joins, two of two (revision 1), and GammaOrg, two of three (revision 2); every revision of epoch 1 after it is two
  later (the checkpoints 0 to 6 at 9, 11, 12, 14, 15, 16 and 18), epoch 2 as before. New files: the revisions 0 to 2
  with their commits and trust anchors, `QA-keyStatements.json`; `QA-proof-revision-4/8/10` are `-6/-10/-12`.
  The trust anchor names the three URLs of the roaming network, its QR code has 591 characters. The tests and
  `examples/validate-examples.ts` check the genesis from the trust anchor of revision 0 and follow the key statements
  to the keys of today; the values of the tests WWCP_POI3 calculated are those of `c1b641b` for this run.

- `poi-histories.json` and `poi-refusals.json` of WWCPPOIConformanceTests `d8c91dd` vendored byte for byte, 61
  vectors new, all taken and refused here already, in the words of WWCP_POI3 at `c1b641b`. `poi-histories.json`,
  154 replays, 37 of them of a fourth history, of a roaming network whose operator two holders hold: its `urls`
  named, in other forms, in another order and removed, and refused signed by one holder, with another old value,
  changed element by element and of 13 values; a holder joining and leaving, the keys or the quorum first, and
  refused without the new identity key, by one holder, by identity keys alone, and where the version after breaks the
  rule of the quorum. `poi-refusals.json`, 343 vectors, 24 of them versions: 19 of `urls`, among them their place
  after the tree hash algorithms and before the operator, and 5 of the quorum.

- WWCP_POI3 refuses what this library refuses of a change set, since WWCP_POI `bc554b2`, the change 0.4.0 names as
  proposed for it on top of `62390ca`: a property it does not read, of the change set, of a change or of a
  precondition; a `createdAt` not written as `yyyy-MM-ddTHH:mm:ss.fffZ`; a roaming network given as a number. No change
  of this library. Probed with the 88 change sets of ZProbePreconditions on WWCP_POI `bc554b2` and this library at
  0.4.0: the same verdict and words for each.

- `poi-histories.json` of WWCPPOIConformanceTests `a776b40` vendored byte for byte, 117 replays, 11 of them new, of
  what WWCP_POI `bc554b2` refuses of a change set, all refused here already: a property not read of a change set and of
  a change, a `createdAt` without milliseconds and with an offset, a roaming network given as a number, each with its
  commit identified over the change set as given, refused in the same words by both, and as it is written again,
  refused by both, by this library as "The commit identification '…' is not the one of its content", for it identifies
  a commit over a change set it does not read as given; and a property not read of a precondition, "Invalid
  precondition 0!" by both.

### Migration

- A roaming network may name the URLs of its copies, `urls`, between its tree hash algorithms and its operator: a
  version, a trust anchor or a change set with them, which 0.4.0 refused, is taken, and they are part of the content
  its ETags and identifications are of. They are changed as a whole, by the roaming network operator.
- The quorum of a roaming network operator, more than half of the holders of its keys of each kind, is checked of every
  version, no longer after each change: a change set changing its keys and its `minConsensus` one by one, e.g. a second
  holder joining the only one, which 0.4.0 refused at the first of these changes, is taken. Where the version after a
  change set breaks the rule it is refused in the words of the quorum alone, "The minConsensus 9 of the roaming network
  operator 'OCC' needs signing keys of as many holders, not of 3!", where 0.4.0 began with "Change 0: The given JSON
  representation of a roaming network operator is invalid: ".
- A quorum of one is written as none: a version writing `"minConsensus": 1` and a change giving `minConsensus` as 1,
  which 0.4.0 took, are refused; producers leave it out and remove it.
- `OperatorTrust.followedBy` asks of a later key statement the quorum trusted before, no longer the larger of it and the
  quorum the later statement states: a key statement by which a holder joins, which 0.4.0 refused there, is followed,
  and a version whose key statement its own quorum did not sign is refused when it is read, as before.
- New in the API, nothing removed: the `urls` of a `RoamingNetwork`, `KeyStatement.verifyChain`,
  `KeyStatement.parseChain` and `KeyStatement.verifyRequiring`, and a third, optional parameter of
  `RoamingNetworkOperator.parse`, when its quorum is checked.
- The dependencies are those of 0.4.0, `@vanaheimr/cose` ^0.15.0 and `@vanaheimr/metrological-cbor` ^0.12.0. The
  minimum runtime remains Node 22.18, and the package remains ESM-only. The package is 4.0 MB unpacked, where 0.4.0
  was 3.9 MB.


## 0.4.0 (2026-11-13)

Change sets and commits as WWCP_POI3 writes them again, and EV Taler phase 3: a change is read, applied and refused as
WWCP_POI3 reads, applies and refuses it, each party read again right after the change that changed it; a change set and
its commit are identified and signed over what WWCP_POI3 writes of them again, not over them as given; a charging
station operator names where drivers pay ad hoc (`webPaymentURL`) and ask for offers (`offersURL`), and a charging pool
naming EV Taler the secure dynamic QR code of its stations; a profile of contracts binds the price of a session started
through an e-mobility provider. Each of them is probed against WWCP_POI3, what differs named below, and the vectors of
WWCPPOIConformanceTests `448fc73` hold, none deviating, on the run of WWCP_POI `76d3653`. See [Migration](#migration)
before upgrading: versions and change sets 0.3.0 took are refused, others it refused are taken, and the words of many
refusals change.

- `poi-evtaler.json` of WWCPPOIConformanceTests `448fc73` vendored byte for byte and run in
  `tests/conformance.test.ts`: the amounts of EV Taler (concepts/EVTaler.md of WWCP_POI, section 9 and open point 3,
  no part of SPECIFICATION.md), 57 vectors. The gross rates of the simple profile of a charging tariff or why it has none
  (4 priced, 14 not), what a step costs, rounded up to the minor unit of the currency, or that the tariff does not price
  it (17 and 2), and the price of a session, rounded to the nearest, half away from zero (20). No change of the
  library: it calculates all of them as WWCP_POI3 does.

- The authentication mode SecureDynamicQRCode, as WWCP_POI `76d3653` reads it (EV Taler, decision D8 of
  concepts/EVTaler.md): the channels the stations of a charging pool give the URL of their secure dynamic QR code over,
  with its time-based one-time password of OCPP 2.1, `BLE`, `Display` and `NFC`, at least one, each once, by its exact
  name and in the ordinal order of their names; no other type names channels. A charging pool naming the payment option
  EVTaler, as it is at runtime with what its templates give it, names it too, its own or of a template, where its
  operator has an EV Taler merchant: "The charging pool '…' names the payment option 'EVTaler' without the
  authentication mode 'SecureDynamicQRCode': an EV Taler session names the one-time password its EVSE gives right
  then!", checked as the merchant rule, when an operator is read and after the last change of a change set, so that a
  change set adds the merchant, the payment option and the code in any order. Probed against WWCP_POI3 at `76d3653`: the
  43 versions of ZProbeNetworks alike in verdicts and words, one in a JToken text of C# with CRLF only. Example A15
  prints the authentication modes of Jena Paradies as the C# example does.

- The frozen run is `csharp-76d3653` (WWCP_POI `76d3653`, Hermod `c5ff091b`, Styx `a6b9f9fb`, .NET 11), AT
  `2026-11-12T21:55:00.000Z`, in place of `csharp-c4c3c5a`: revision 11 of epoch 2 is "Jena Paradies: EV Taler, with a
  secure dynamic QR code" now, which the old run, the payment option alone, no longer is. Vendored byte for byte from
  WWCPPOIConformanceTests `a81db5f` with it: `poi-history.json`, `poi-refusals.json` (6 versions of the code refused or
  held otherwise), `poi-histories.json` (Jena Paradies of history-parties with the code; 3 replays new: the payment
  option without the code refused, the code first, the code removed while named refused) and `poi-qidigital.json`.
  The tests on QA hold the values of the new run, mapped by content; what WWCP_POI3 calculated of changed versions
  (after ETags of the change sets of element, embedded, infrastructure and release changes, the ETags and
  identifications of the preconditions and change sets, the versions with an EV Taler merchant) calculated again by
  WWCP_POI3 at `76d3653` on the very same versions, all alike.

- `poi-histories.json` of WWCPPOIConformanceTests `d552a8a` vendored, its other vectors those of `674b173`: 4
  replays of a change set WWCP_POI3 writes again, it and its commit identified and signed so (`791219c`): a
  precondition with ` DE*GEF `, `preconditions: []` and `metadata: {}` taken; the precondition identified as given
  refused, "is not identified by its content".

- `poi-refusals.json` and `poi-histories.json` of WWCPPOIConformanceTests `674b173` vendored, its other vectors those of
  `3bb2928`: 11 vectors this library took and refused as given already, of where drivers ask for offers (`offersURL`,
  refused and held as written otherwise, signed for `payments`) and of preconditions held, changed and of no entity.

- A commit is identified and signed over its change set as WWCP_POI3 writes it again (`RoamingNetworkCommit.TryParse`),
  as its change set is since `7f5fbe5`: a change set with `metadata: {}`, `preconditions: []` or a precondition with
  ` DE*GEF `, its commit identified over it as written again, this library refused, "The commit identification '…' is
  not the one of its content, '…'!", where WWCP_POI3 takes it (reported by WWCPPOIConformanceTests). A change set is
  read in the order WWCP_POI3 reads it, identified by its content last, so that one wrong in two ways is refused for
  the same: its roaming network and createdAt first, then its changes, ETags, description, metadata, preconditions and
  signatures. With the change proposed for WWCP_POI3 on top of `62390ca` (a change set names only what it is written
  with, its createdAt and roaming network as it writes them again), WWCP_POI3 refuses what this library refuses, a
  property it does not read, a `createdAt` written otherwise, a roaming network given as a number, in its words: the 88
  change sets of ZProbePreconditions alike in verdicts and words.

- `poi-verifier.json` and `chargy/POIPrices` of WWCPPOIConformanceTests `3bb2928` vendored, its other vectors those of
  `86dfc09`: 3 vectors of the profile of contracts (WWCP_POI `b414296`), `sessionPrice-contract-profile` bound,
  `sessionPrice-adhoc-contract-profile` and `sessionPrice-subscription-mode` unsupported, and their documents
  `contract-profile.chargy`, `adhoc-contract-profile.chargy` and `subscription-mode.chargy`.

- EV Taler, phase 3, as WWCP_POI `62390ca` takes it: the merchant of an operator (`evTaler`) names where drivers ask
  for offers, if the operator makes them, its optional `offersURL` (`EVTalerMerchant.offersURL`), a base URL as its
  merchant base URL is one: HTTPS, ending in '/', without user, query and fragment, "The offers URL '…' must be an HTTPS
  URL! (Parameter 'OffersURL')"; read after the exchanges and checked after the merchant base URL, as WWCP_POI3 reads
  and checks it; written as Hermod writes it, or refused, "The offers URL '…' is written as '…'!". Without it, a merchant
  is written as before, byte for byte. `evTalerSessionPrices` gives what prices a session at an EVSE, as the backend of
  an operator makes its steps (`EVTalerContractTerms.TryGetSessionPrices`): its EV Taler tariff, the price statement
  current when the session begins that prices it, one of an EVSE before the station's before the pool's, and the
  elements. Probed with 29 merchants on WWCP_POI3 at `62390ca` (Hermod `c2f4bdde`): the same ETags, refusals and
  words, but for the line ends of a JSON object named in a refusal, which .NET writes as the platform does.
- A change set is identified by its content as WWCP_POI3 writes it again (`ToJSON`), not only by its changes: its
  preconditions each with its entity type and identification trimmed, also to nothing, without its context and any
  other property, none where there are none (`preconditions: []`); its roaming network trimmed; its description as Styx
  reads a text in languages (each language in lower case, a text of no language it reads left out), none where it is
  JSON null or has no text left; no metadata where they hold nothing. This library identified them as given: a change
  set with ` DE*GEF*P1 ` in a precondition, identified so, it took, which WWCP_POI3 refuses as "not identified by its
  content". Its signatures are verified over it as written again, as WWCP_POI3 signs and verifies them
  (`ToJSON(Embedded: true, IncludeSignatures: false)`), not over it as given, also of the changes written again since
  `eb607f9`. Read as WWCP_POI3 reads it: the texts of a precondition trimmed, empty ones read and refused when applied,
  "Precondition 0: the ChargingPool '' does not exist!", where this library said "Invalid precondition 0!"; its
  roaming network trimmed and compared without case (`RoamingNetwork_Id`), refused in the words of WWCP_POI3 where it
  is missing, JSON null or blank ("Invalid 'roaming network identification'!"); a description or metadata that is no
  JSON object refused ("JSON property 'description' is not an object!", "The metadata must be a JSON object!"), which
  this library took. Probed with 88 change sets with ZProbePreconditions on WWCP_POI3 at `c4c3c5a`, each identified as
  given and as WWCP_POI3 writes it: the same verdicts and words but for those this library refuses where WWCP_POI3
  takes them: a property it does not know of a change set, a change or a precondition, which WWCP_POI3 leaves out; a
  `createdAt` written otherwise than `yyyy-MM-ddTHH:mm:ss.fffZ`, which it writes so; a roaming network given as a
  number, which it reads as its text.

- A profile of contracts, `chargy-contract-gross-rates/v1` (`CONTRACT_GROSS_PRICE_PROFILE`), binds the price of a
  session started through an e-mobility provider, of a contract with it, as WWCP_POI `b414296` takes it: a price
  agreement whose `chargingMode` is `contract` is `bound` of it, of the same rates as the simple profile, and its price
  is the one the CPO charges the provider; what the provider charges its customer stays unproven. Contract mode of the
  simple profile stays `unsupported`, as the vector `sessionPrice-contract-mode` has it ("Contract mode requires an
  additional profile"), and so does `adhoc` of the profile of contracts.
- `examples/validate-examples.ts` checks example A16 as its `Validate()` does: from the file the app kept alone, against
  the trust anchor of epoch 2, the station proof at the time the session began; both steps in their contract terms
  against it and the price statement of the EVSE; the start and the end value in OCMF with the key of the meter the
  proof gives, by an OCMF verifier of its own as `VerifyOCMF` of `exampleA16.cs`; and the settlement statement, signed
  by `DE*GEF` with its key for payments. Refused: another price, the end value left out, step 1 of another merchant,
  step 2 naming the end value as the start. What it prints is what the C# example printed in a run of WWCP_POI
  `c4c3c5a`, line for line. `npm run examples` checks it on the run vendored here, `csharp-c4c3c5a` (below), the nightly
  runs of WWCPPOIConformanceTests on a new run of WWCP_POI master. README lists every test file.
- The test vectors of a new run of the C# examples, `tests/vectors/csharp-c4c3c5a` in place of `csharp-045e180`:
  WWCP_POI `c4c3c5a` with Hermod `850cab3d` and Styx `21d00134`, examples A1 to A16, MakeProofs at
  `2026-11-10T05:54:00.000Z` (`tests/at.ts`). The head of epoch 2 is revision 11, as before; example A16 adds the file
  the app keeps of its EV Taler session, `driver/evidence-DE_GEF_E1_1-evTaler.json`. With them, of
  WWCPPOIConformanceTests `228041d`, byte for byte: `poi-history.json` (the price statement of that file new, 9),
  `poi-refusals.json` (307, 33 of them with a reason now), `poi-histories.json` (89 replays, 13 new of the web payment
  page signed for payments), `poi-qidigital.json`, `poi-verifier.json` (109, `sessionPrice-flat-fee` bound) and
  `chargy/POIPrices` with `flat-fee.chargy`. The tests on QA hold the values of the new run, mapped by content, a key
  a test picks by its position the key now there; those WWCP_POI3 calculated of changed versions (the after ETags of 75
  element, embedded, infrastructure and release change sets, the ETags of preconditions, the versions with an EV Taler
  merchant) are calculated again by WWCP_POI3 at `c4c3c5a`, and this library takes the very same versions.
  `tests/conformance.test.ts` 825.
- `poi-histories.json` of WWCPPOIConformanceTests `86dfc09` vendored, its other vectors those of `228041d`: 4 replays of
  the roles every commit must be signed in (POI3-ISSUES.md S24), `required-role-*`, naming `requiredSignatureRoles`,
  which `tests/conformance.ts` now gives the options of the history of a replay: a commit signed in the role
  `roamingNetworkOperator` only by a key of DE*GEF, which the version does not certify for it, or not in it at all, is
  refused; one key that may sign in it is enough. And `offer-of-a-provider-overlapping`, two offers of an e-mobility
  provider overlapping at its EVSE group, refused (9.4). 94 replays, `tests/conformance.test.ts` 830.
- For development, Vite 8.3.7 (Rolldown 1.2.18) and typescript-eslint 8.72.2. TypeScript stays at 6.0:
  typescript-eslint 8.72.2 still requires a version below 6.1.
- The simple profile of gross rates (`chargy-gross-rates/v1`) takes a flat fee without a step size, as a FLAT price
  component has none ("A FLAT price component has no step size!"), and as WWCP_POI `c4c3c5a` takes it: it asked every
  component for a step size of at least one, so that a price agreement of a flat fee was `unsupported`, never `bound`,
  with no gross rates. A flat fee with a step size, also `null`, is none of the profile; energy and time need one of at
  least one, as before. `grossRates` is a module of its own, not exported, tested apart.
- A change is read as WWCP_POI3 reads it and refused in the words of its refusal after "Change N: ", as WWCP_POI3
  refuses it with the change proposed for it on top of `8b0580f` (`RoamingNetworkChange.Refusal`, shared by its
  constructor and `TryParse`; without it WWCP_POI3 says "Invalid change 0: …", and where its constructor refuses, the
  words of an `ArgumentException`, e.g. "Value must not be empty. (Parameter 'EntityId')"). Its texts: anything but a
  text refused, also JSON null, "Change 0: the kind must be a text!", where this library said "The kind of change 0 must
  be a text!", in the order WWCP_POI3 reads them, all before the element path; the kind trimmed, also when nothing is
  left, "Change 0: unknown kind ''!"; a parent type or identification empty, "Change 0: its parent entity type and
  identification must not be empty!", which this library refused only when applied, as not the parent; the property
  name of a segment of an element path trimmed. The context of a change is checked, "Change 0: the JSON-LD context of
  the roaming network change must be '…'!", also JSON null, where this library took any. A change set is identified by
  its changes as WWCP_POI3 writes them again (`ToJSON(Embedded: true)`): without the context of a change or of a
  segment, without an empty element path, the property name of a segment trimmed; this library identified it by them as
  given, taking a change set WWCP_POI3 refuses as not identified by its content. Probed with 77 change sets with
  changes refused when read and the 630 of the earlier probes: the same verdicts as WWCP_POI `8b0580f`, the same words
  as with the proposed change, but of a change or a segment naming a property it does not have: WWCP_POI3 does not
  refuse it when read, and then refuses the change set as not identified by its content, this library "Change 0 must
  not name the property 'foo'!".
- A new value not given as the content holds it is refused as WWCP_POI3 refuses it (`TryHeldAsGiven`): after the party
  the change changed is read again, not before, and naming what the content holds. "Change 0: the property 'name' of the
  charging pool 'DE*GEF*P1' is not given as the content holds it, '{"en":"x"}'!" of an `UpdateProperty`; "Change 0: the
  EVSE group 'DEGEFEG9' to add is not given as the content holds it, '{"@id":"DE*GEF*EG9",…}'!" of an `Add`, the
  entity without its lastChange; "Change 0: 'chargingConnectors['1']' of the EVSE 'DE*GEF*E1*1' is not given as the
  content holds it, '…'!" of an element change, its element or the property of its element; "… is given as '[]', which
  the content does not hold at all!" of a value it holds none of. This library named where it was written otherwise and
  why, "Change 0, the charging pool 'DE*GEF*P1': 'name' is not given as the content holds it: a text in languages names
  each language as Styx writes it, in lower case, with a text!", the place of an element by its index, before reading
  the party again: of an `Add` with an identification written otherwise and an invalid content, it named the
  identification, WWCP_POI3 the content. `notWritten` tells what the content holds where it is written otherwise,
  `heldAs` makes a new value so. Also held as WWCP_POI3 holds them, where this library took them as given: flags,
  `currentTypes` and `chargingModes`, in the order of their values, each once (`POIJSON.FlagsToJSON`); data licenses
  given empty, which the content leaves out, of every entity; a hotline, trimmed; a language given by its number, also
  with a sign, by its name. A new value of a property is checked as a value too, a URL or a currency, as within an
  object, where a version written otherwise refused it. Probed against WWCP_POI `8b0580f` with 88 change sets on the QA
  network, one with connectors on an EVSE: the same verdict and words for each, but a change refused as WWCP_POI3's
  constructor refuses it ("Invalid change 0: …"; refused so since, see above), and, as before, who must sign identity keys of the roaming network
  operator given twice. The earlier probes: the same verdicts, now also the words of the
  spellings probe's `Add` with an identification written otherwise and an invalid content.
- A change whose old value is no longer there is refused naming the value it found, as WWCP_POI3 names it
  (`POIJSON.ContentText`): its canonical JSON, "absent" for none. "Change 0: the property 'name' of the charging pool
  'DE*GEF*P1' is no longer the expected old value, but '{"en":"Jena Paradies"}'!", of every kind of entity, its
  embedded objects and the roaming network operator; "…'chargingConnectors['3'].format' of the EVSE 'DE*GEF*E1*1' is no
  longer the expected old value, but '"CABLE"'!" of an element change; "Change 0: the property 'name' is no longer the
  expected old value, but '{"en":"Quality Assurance"}'!" of the roaming network itself, which is no entity named, as
  WWCP_POI3 names it, where this library named it "the property 'name' of the roaming network 'QA'". A change of a
  complete entity names, as before, only whether it exists. Probed against WWCP_POI `8b0580f` with 59 change sets on
  the QA network, one with connectors on an EVSE, of every kind of entity, of properties there and absent, of an old
  value expecting one absent, of the roaming network itself and of the second change of a change set: the same words
  for each. The earlier probes: the same verdicts and words as before, now also the old values.
- What a change set changes is read again right after each change, as WWCP_POI3 reads it (`TryApplyRegistryChange`,
  `TryApplyInfrastructureChange`, …): the party the change changed, a charging station operator for its
  infrastructure, templates, groups, tariffs, offers, parking spaces and energy meter templates and groups, the party
  embedding a model, a release, a certificate, a grid connection point or parking data, the roaming network operator.
  A change making one a party WWCP_POI3 does not read is refused in its words, "Change 0: Invalid hotline phone number
  '42'!", not after the last change without them; a change set making a party invalid and valid again is refused, as
  WWCP_POI3 refuses it, where it was taken before; of two changes making a party invalid, the first is named, not what
  is read first. The groups, offers and payment options of a charging station operator are still checked after the last
  change, as WWCP_POI3 checks them there. The properties of the roaming network itself are taken as WWCP_POI3 takes
  them: "Change 0: invalid name: A multi-language text must be a JSON object!", "the data source must be a nonempty
  text!" (a blank one taken before), "the custom data must be a JSON object!", "a roaming network has no keys of its
  own: they are the keys of its RoamingNetworkOperator!", "the property 'foo' does not exist!" for one it has not,
  "Add of the roaming network itself is not supported yet!". Its operator: "the operator of a roaming network is
  changed, but neither added nor removed!", "the roaming network operator 'XYZ' does not exist!", "a roaming network
  operator of this roaming network belongs to RoamingNetwork 'QA', not to …". Probed against WWCP_POI `8b0580f` on the
  QA network with 88 change sets, every kind of party and of what it embeds, invalid values, invalid values made valid
  again, two of them in either order: the same verdict for each, the same words for each but two, which this library
  words otherwise for every kind of entity, not as it reads them again: an old value no longer there, which WWCP_POI3
  names, "…, but '{"en":"Quality Assurance"}'!" (named so since, see above), and a new value the content does not
  hold (refused so since, see above). The 116 change sets of the
  spellings probe: four more in WWCP_POI3's words, the rest as before. The reading again costs about 1 s of the 80-odd
  seconds of the conformance tests.
- The web payment page of a charging station operator, a charging pool, a charging station and their templates, as
  WWCP_POI `848cc52` has it (`webPaymentURL`): the URL where an EV driver pays ad hoc, without an e-mobility provider,
  and starts a session, found in the static data before standing in front of a station; not the URL in the dynamic QR
  code of a station, which is of one EVSE and never part of them. Read and written as WWCP_POI reads and writes it,
  refused when no text or no URL ("Change 0: Invalid web payment URL '42'!"); taken by the members of a template
  without their own (effective pools and stations); changed and removed by change sets. Whoever changes it redirects
  payments: a change of it needs a signing key that may sign `payments`, and a pool, a station or a template added
  with one, a pool by one of its stations as well, a key that may sign `infrastructure` and `payments`, "… that may
  sign 'infrastructure' and 'payments'!". The usage of a change is now a set of usages a key names all of; the roaming
  network operator still signs everything it owns by a key for `party`. Commits with a web payment page were refused
  before. Probed against WWCP_POI `8b0580f` on the network of its `WebPaymentURLTests` and 23 change sets, unsigned and
  signed by keys for `payments`, `infrastructure`, `party` and both: the same verdict and the same signers for each, the
  same content after each of the 19 taken, the two invalid values in the same words since every change is read again.
- `examples/validate-examples.ts` checks example A15 as its `Validate()` does: the station proof of DE*GEF*E1*1 the app
  gets, against the trust anchor of epoch 2, with the EV Taler merchant of DE*GEF; the EV Taler tariff of the EVSE and
  the exchanges in its currency the app shows, those in another currency not offered there; the merchant base URL and
  the merchant key every offer must name; and the proof refused once its merchant key is changed to the key of an
  exchange, the root its attestations do not attest the one WWCP_POI names. What it prints is what the C# example
  printed in the run `csharp-045e180`, line for line.
- A charging station, EVSE or energy meter given twice within one charging station operator is refused, as WWCP_POI
  `e76e5d0` refuses it: "The charging station 'DE*GEF*S1' of the operator 'DE*GEF' must not be given twice!", the same
  for an EVSE and an energy meter. Before, a station in two of its pools, or an EVSE in two of its stations, was taken,
  by WWCP_POI3 too; proofs, price statements and evidence name them by their identifications alone. Three refusals of
  `poi-refusals.json` of WWCPPOIConformanceTests `bfc8fa0` hold them, one of each, in the words both give.
- Data licenses that differ in case only are given twice (Hermod `f7b00ef2`): "OWN-1.0" and "own-1.0", "CC BY 4.0" and
  "cc by 4.0".
- Refusals speak as WWCP_POI `74f1d8e` and Styx `21d00134` speak them: "An" before A, E, I and O, "A" before any other
  letter ("A public key of …", "An EU vehicle category of …", "An ENERGY price component needs a positive step size!");
  numbers without trailing zeros ("22000.5 W", not "22000.50 W"); "Invalid opening times: " once, not twice; "Besides
  its grid operator, the grid connection point '…' can only be maintained by a charging station operator or a parking
  operator, not by …!".
- The refusals of changes say their articles as WWCP_POI `8b0580f` says them: "the property 'maxPower' of an EVSE
  group can not be changed!", "of an energy meter model", "of an EVSE template", not "of a EVSE group". A group, a
  template, a tariff or a charging pool added below another parent than its charging station operator is refused in
  WWCP_POI's words: "Change 0: an EVSE group 'DE*GEF*EG9' belongs to ChargingStationOperator 'DE*GEF', not to
  ChargingPool 'DE*GEF*P1'!", not "the EVSE group … is added to its charging station operator 'DE*GEF', …". Probed
  against WWCP_POI `8b0580f` on 29 change sets of every kind of entity: 27 in the same verdict and words. WWCP_POI
  refuses one change when it reads the change set, in other words, and takes the parent 'de*gef' for 'DE*GEF' (see
  below).
- A change names the infrastructure of a charging station operator in every spelling its identification type considers
  equal, as WWCP_POI3 finds it (`StoredId`): `DEGEFP1`, `DEGEF*P1` or `degefP1` for the charging pool `DE*GEF*P1`,
  `DE*GEF*E11` for the EVSE `DE*GEF*E1*1`, `de*gef` for its operator, as the entity, as its parent and as the parent it
  is added to. The operator is the one its identification names, as its type reads it, and signs the change, whether it
  exists or not ("… needs a signature by a signing key of the ChargingStationOperator 'DE*XXX'!"). Before, only the very
  text it is kept with was found, and other spellings were refused. Refused in WWCP_POI3's words: "invalid charging pool
  identification 'de*gef*p1'!", "the charging station operator 'DE*XXX' of the charging pool 'DE*XXX*P1' does not
  exist!", "adding the charging station '…' needs its ChargingPool as its parent!", "the charging pool '…' of the
  charging station '…' does not exist!", and an entity added under an identification its type writes otherwise, "the EVSE
  group 'DEGEFEG9' to add is not given as the content holds it, '{"@id":"DE*GEF*EG9",…}'!".
- The kind, the entity type and the entity identification of a change are read trimmed, as WWCP_POI3 reads them
  (`ParseMandatoryText`), and the identification of a change set is of its content so read: a change set naming
  `' DE*GEF*P1'` is identified as one naming `'DE*GEF*P1'`, and refused, "is not identified by its content", when
  identified by the text untrimmed.
- Probed against WWCP_POI `8b0580f` on 190 change sets, as `TryApplyPendingChangeSet` reads and applies them and
  `TryCheckCoSigning` names their owners: the same verdict for each, the same content after each of the 94 taken (after
  ETags of `CreateChangeSet`), the same words but for seven. Four have two faults at once, refused in another order (an
  EVSE removed whose station then exceeds its maximum power and whose group names it; a tariff without elements added
  under another spelling); a tariff without elements is refused without "Change 0: ", as this library reads the
  operator once after all changes; and WWCP_POI refuses an empty identification and a parent type without its
  identification when it reads a change set, as "Invalid change 0: …" (refused so since, see above). Who must sign a change of a party without
  signing keys was named otherwise in four of them (see below).
- A change of a party without signing keys, which the roaming network operator signs in its place (`SignerOf`), is
  refused unsigned as WWCP_POI3 refuses it (`TryCheckCoSigning`): naming the roaming network operator, by as many
  holders as its quorum needs, not the party, which has no key to sign with, e.g. "… needs signatures by signing keys of
  2 holders of the roaming network operator 'OCC'!"; signed by a key of it that may sign neither the usage of the
  change nor `party`, with both, "… needs a signature by a signing key of the roaming network operator 'DE*RNO' that
  may sign 'certificates' or 'party'!". Of several owners, e.g. of a grid connection point, the roaming network
  operator is named with its quorum too, its identity keys as well, once each, and "signatures" where one owner needs
  more than one holder. Probed against WWCP_POI `8b0580f`: the 190 change sets above and 11 more name who must sign
  them alike, word for word.
- The key statement of the roaming network operator is refused as its constructor in WWCP_POI3 refuses it: an identity
  key given twice ("An identity key of a key statement must not be given twice!") before the order of its identity keys
  is looked at, and a signature by one identity key given twice ("An identity key signs a key statement once."), which
  was taken before; its validity in C#'s words. Probed against WWCP_POI `74f1d8e` on 36 versions of QA, the same
  verdict and words for each. Four vectors of `poi-refusals.json` follow the new words.

### Migration

- A charging pool naming the payment option `EVTaler`, its own or of a template, whose operator has an EV Taler
  merchant, names the authentication mode `SecureDynamicQRCode` with at least one of the channels `BLE`, `Display` and
  `NFC`: a version or change set without it, which 0.3.0 took, is refused. No other authentication mode names channels.
- A change set is identified, and its signatures are verified, over it as WWCP_POI3 writes it again, and so is its
  commit: one identified over what it was given as, with an untrimmed text, a context or another property in a
  precondition, an empty `preconditions`, `metadata` or element path, a description in languages written otherwise,
  which 0.3.0 took, is refused, "is not identified by its content"; one identified as WWCP_POI3 writes it, which 0.3.0
  refused, is taken. Producers identify and sign change sets and commits as WWCP_POI3 does.
- A change set is refused where a change makes a party one WWCP_POI3 does not read, also when a later change makes it
  valid again, which 0.3.0 took; the change is named, "Change N: …", in the words of WWCP_POI3. A change naming a
  JSON-LD context other than its own, a description or metadata that is no JSON object, or a new value the content does
  not hold as given is refused as WWCP_POI3 refuses it.
- Messages of refusals checked by their text change where 0.3.0 worded them on its own: a change refused when read
  ("Change 0: the kind must be a text!"), an old value no longer there, which now names the value found, a new value
  not given as the content holds it, who must sign a change of a party without signing keys, the articles of entities
  ("An EVSE group", "of an energy meter model") and numbers without trailing zeros.
- A charging station, an EVSE or an energy meter given twice within one charging station operator, and data licenses
  that differ in case only, which 0.3.0 took, are refused. So is a key statement of the roaming network operator with
  two signatures by one identity key.
- A change names the infrastructure of a charging station operator in every spelling its identification type considers
  equal, `DEGEFP1` for `DE*GEF*P1`: change sets 0.3.0 refused for another spelling are taken, and an entity added under
  an identification its type writes otherwise is refused.
- Versions and commits with a web payment page (`webPaymentURL`) or an offers URL of an EV Taler merchant (`offersURL`),
  which 0.3.0 refused, are taken. A change of a web payment page needs a signing key that may sign `payments`, and an
  entity added with one a key that may sign `infrastructure` and `payments`.
- A price agreement of a flat fee, which 0.3.0 gave as `unsupported`, is `bound` of the simple profile of gross rates
  where its FLAT component has no step size; one with a step size, also `null`, is none of the profile. A price
  agreement whose `chargingMode` is `contract` is `bound` of the new profile `chargy-contract-gross-rates/v1`
  (`CONTRACT_GROSS_PRICE_PROFILE`), and stays `unsupported` of the simple profile.
- New in the API, nothing removed: `evTalerSessionPrices` and its type `EVTalerSessionPrices`, the `offersURL` of an
  EV Taler merchant, `CONTRACT_GROSS_PRICE_PROFILE`.
- The dependencies are those of 0.3.0, `@vanaheimr/cose` ^0.15.0 and `@vanaheimr/metrological-cbor` ^0.12.0. The
  minimum runtime remains Node 22.18, and the package remains ESM-only. The package is 3.9 MB unpacked, where 0.3.0
  was 3.7 MB.


## 0.3.0 (2026-11-08)

WWCP_POI3 as the measure: a roaming network is read as WWCP_POI3 reads it and refused in its words, change sets apply
what WWCP_POI3 applies (the entities a party embeds, element changes, preconditions, no lastChange going back),
histories require the signature roles WWCP_POI requires and take a checkpoint with the signatures that verify, and EV
Taler phase 2 checks the steps and the settlement of a session. Each of them is probed against WWCP_POI3, what differs
named below, and the vectors of WWCPPOIConformanceTests `215023a` hold, none deviating. See [Migration](#migration)
before upgrading: versions, change sets and signatures 0.2.0 took are refused, and the types of three properties change.

- A roaming network is read as WWCP_POI3 reads it (`RoamingNetwork.TryParse` and the TryParse of every entity) and
  refused in its words and its order: JSON types, mandatory properties, values, identifications, names of enumerations,
  currencies, URLs, timestamps, texts in languages, data licenses, and what the constructor of each entity refuses of
  what it read (`src/network/reading.ts`, `poiJSON.ts`, `poiValues.ts`). Every kind of entity it reads: the roaming
  network and its operator; charging station operators with their pools, stations, EVSEs, connectors, energy meters,
  templates, groups, tariffs, tariff templates, groups and offers, brands and parking spaces; manufacturers of charging
  stations and energy meters with their models, transparency software manufacturers with their releases, conformity
  assessment bodies, e-mobility providers, grid operators with their grid connection points, parking operators.
- The references the constructor of the roaming network checks, and the identifications it keeps unique among them,
  interleaved in its order (`references.ts`): manufacturers, models, hardware revisions and firmware versions, releases,
  certificates, grid connection points, charging stations, parking spaces and maintainers the network does not have, a
  station or an energy meter contradicting its model, a key of two parties. After the last change of a change set, bare,
  in the order of `RoamingNetwork.ChangeSets.cs`, a reference the version before resolves named as one the change set
  withdrew. They replace the separate checks of identifications, versions, certificates, EV Taler and keys of parties.
- 1268 versions probed against WWCP_POI3 at 89d2e02 are taken and refused alike, in the same words, but for nine agreed:
  five identifications of the roaming network and its operator given as numbers, which keep the words of this library
  for WWCP_POI3 to take, and four messages of the CBOR and COSE libraries.
- Values WWCP_POI3 writes otherwise than given are refused in the words of its written form (`writtenForm.ts`): a
  number, a boolean or a text given as another JSON type it reads it of (`"0.390"` as 0.390, `"TRUE"` as true, 5 as
  `"5"`), coordinates of texts and booleans, durations in seconds in whole ticks of 100 ns without trailing zeros (1.50
  as 1.5), the width and height of an image; opening times as Styx writes them, `24/7` always, hours `HH:mm`, periods
  UTC, empty lists and free texts left out; NUTS codes in upper case, a list written otherwise compared element by
  element with the one WWCP_POI3 writes; addresses with their countries by their alpha-3 codes, their street, postal
  code and time zone trimmed, their other texts as given and left out where empty, their languages in lower case,
  nothing else. A country is read as `Country.TryParse` of Styx reads it, of its 251 countries (`countries.ts`): by its
  alpha-2 or alpha-3 code in any case, its numeric code, its calling code or one of its names, and refused where it
  names none. Of 164 more versions probed against WWCP_POI3 at 89d2e02, 163 are taken and refused alike, in the same
  words; the one left gives a number with an exponent, which the probe writes otherwise before WWCP_POI3 reads it.
- Two charging tariff offers of an operator must not overlap (`offers.ts`, `OverlappingOffers` of WWCP_POI3, SPECIFICATION.md
  9.4): covering one EVSE, for some of the same sessions (ad hoc, or contracts of a provider both name, or one names
  none), at some of the same times within their `notBefore` and `notAfter`, both inclusive, and their opening times in the
  time zone of the EVSE's charging pool, with what its templates give it, else UTC; local times as `TimeZoneInfo`
  converts them, one a change to daylight saving time skips the first after it, one it gives twice the one of standard
  time; exceptional closings
  close, exceptional openings open. Refused in its words, at the first EVSE in the ordinal order, as the constructor of
  the operator refuses it, also after a change set. After a change set also two offers of an e-mobility provider the
  change set changed that overlap and did not in the version before (`NewProviderOfferOverlap`); by the changes of
  others they may. Of 64 versions probed against WWCP_POI3 at d1c41ca, all are taken and refused alike, in the same
  words, also those of time zones a charging pool may not name.
- The time zone of a charging pool or a charging pool template is one of a region of the IANA time zone database, as
  the database writes it, which this platform knows (`timeZones.ts`, `POITimeZones` of WWCP_POI3 `d1c41ca`,
  SPECIFICATION.md 9.4, D17 of the conformance tests): `Europe/Berlin`, also an older name the database keeps for one,
  `Asia/Kolkata` as `Asia/Calcutta`, or of a part of a region, `America/Argentina/Buenos_Aires`. No name of another
  system (`W. Europe Standard Time`), none without a region (`CET`, `UTC`, `Etc/GMT-1`, `US/Eastern`), none in another
  case (`europe/berlin`), none the platform does not know: refused in the words of WWCP_POI3 as the constructor of the
  pool or template refuses it, trimmed, after its images, no longer taken as UTC, nor a Windows name as its IANA name.
  The case is the one Temporal gives (Node 26); without Temporal (Node 22 and 24) Intl gives it of a name, but of an
  older name only the name it stands for, so an older name is then taken in any case (`Asia/KOLKATA`). Of 92 versions
  probed against WWCP_POI3 at `d1c41ca`, 90 are taken and refused alike, in the same words; the two left name
  `America/Ciudad_Juarez` and `Antarctica/Troll`, which .NET on Windows does not find, and this library takes, as Node
  knows them: databases of different age know different names (SPECIFICATION.md 9.4). `poi-refusals.json` of
  WWCPPOIConformanceTests vendored again without the marker of D17: its 10 time zones are refused by their reasons.
- A measurement public key is a key as BouncyCastle 2.7.0 makes one, as WWCP_POI3 checks it (`measurementPublicKey.ts`,
  `MeasurementPublicKey.TryCheck`), refused in its words and those of BouncyCastle: a SubjectPublicKeyInfo of DER
  (`ber.ts`), of RSA, also of PSS and OAEP, its modulus odd, of no prime factor up to 743, of 16384 bits at most and no
  prime, its exponent odd (`rsa.ts`); of EC on the 84 named curves BouncyCastle knows (`curves.ts`, taken from it), a point
  it decodes, compressed, uncompressed or hybrid, on its curve and of its order (`ecc.ts`); of Ed25519 and Ed448 a point
  of no small order; of X25519, X448, ML-DSA, ML-KEM and SLH-DSA of their lengths; of DSA in its group. Its certificates
  DER, as X509CertificateParser reads them, the first of the key, each one issued by the next one, its signature of
  ECDSA, DSA, RSA of PKCS #1 v1.5 or PSS, Ed25519, Ed448 or ML-DSA verified with the key of the next one
  (`certificates.ts`). Of 242 keys and chains of BouncyCastle and variants of them probed against WWCP_POI3 at 89d2e02,
  237 are taken and refused alike, in the same words; taken as given, where WWCP_POI3 checks them: points on curves over
  binary fields, explicit curve parameters, keys of Diffie-Hellman, ElGamal, GOST and DSTU. Not verified, so refused: a
  certificate signed with GOST, SM2 or SLH-DSA.
- Other words: decimals in messages invariant and line breaks `\n`, where WWCP_POI3 writes them in the culture of its
  machine and `\r\n`; timestamps `DateTimeOffset` reads and the written form refuses, refused as invalid; an error of an
  entity changed by a change set without the `Change N:` of WWCP_POI3.
- A price statement reads its price status as WWCP_POI3 reads it (`ChargingPrices.TryParse`), in its words and order,
  under its "Invalid price status of the price statement:": the prices of each charging tariff once, the tariff named
  by its identification `{operatorId}*T{suffix}` (SPECIFICATION.md 2, 12.1, D16 of the conformance tests), their
  elements, at least one, as a tariff has them, no property or JSON-LD context besides. A statement naming another text
  is no price statement: the price evidence of a session holding one has invalid signatures, as WWCP_POI3 gives it
  (`sessionPrice-foreign-tariff`), not valid ones of a tariff outside the references of its EVSE.
- The nine vectors of WWCPPOIConformanceTests `fde40c9` vendored, `poi-refusals.json` of 129 vectors (a version naming a
  charging tariff not as `{operatorId}*T{suffix}`), and `poi-verifier.json`, new here: 106 checks of the verifier
  extensions, meter keys, historical meter evidence, session prices, trust transitions, keys of charging documents,
  trust policy identifications, digests of key statements, offer hashes and publication receipts, against the POI
  fixtures of ChargyWebApp at `fc513cd`, vendored as `tests/vectors/chargy-fc513cd`. Run in `tests/conformance.test.ts`
  as WWCPPOIConformanceTests runs them against this library: a refusal after its control, by its reason; none deviates.
- `poi-refusals.json` of WWCPPOIConformanceTests `7d43d4b` vendored (`586a339` before a rebase there), of 142 vectors:
  13 price statements whose price status is none WWCP_POI3 reads (without one; its prices not an array; the prices of a
  tariff not an object; a property or a JSON-LD context besides, of the status or of the prices of a tariff; a tariff
  not named `{operatorId}*T{suffix}` or named twice, also in another spelling; its elements empty, one not an object or
  without price components), refused as both read them, in the words both give. None deviates.
- `poi-refusals.json` of WWCPPOIConformanceTests `ed91741` vendored, of 273 vectors: 131 versions built from the tests
  of this library and read as WWCP_POI3 reads them, 59 of reading, 18 of references, 33 of written forms, 11 of offers,
  10 of measurement public keys, refused in the words both give. None deviates. Two of them, offers of `Europe/Berlin`,
  WWCP_POI3 takes where .NET runs without ICU, as it then finds no IANA time zone and compares them in UTC (O5 there).
- `@vanaheimr/cose` 0.14.0, the codec still `@vanaheimr/metrological-cbor` 0.12: a key of a party of key type RSA (3) is
  read as Styx reads it, identified by its RFC 9679 thumbprint over n and e, and taken as WWCP_POI3 takes it; 0.12.0
  refused it, "Invalid COSE key: The curve of a COSE key must be an integer!". POI names no signature algorithm of RSA
  (SPECIFICATION.md 4), so such a key signs nothing this library verifies, as before.
- `@vanaheimr/cose` 0.15.0, the codec still `@vanaheimr/metrological-cbor` 0.12. It reads and verifies the
  countersignature of RFC 8152 and holds a key an X.509 certificate writes as `id-RSASSA-PSS` to RSASSA-PSS, as Styx
  `7642de3d` does. This library uses neither, and reads and verifies its keys and signatures as with 0.14.0. For
  development, Playwright 1.65.0 and Vite 8.3.6. TypeScript stays at 6.0: typescript-eslint 8.72.1 requires a version
  below 6.1, and its typed linting needs the compiler API that TypeScript 7 does not ship.
- `poi-refusals.json` of WWCPPOIConformanceTests `d388929` vendored, of 283 vectors: 10 versions naming a time zone of a
  charging pool or a charging pool template that is none of a region of the IANA time zone database, refused by WWCP_POI3
  since `d1c41ca` and taken by this library, marked as its deviation (D17 there).
- A change set changes the entities a party embeds, as WWCP_POI3 applies them (`apply.ts`; RoamingNetwork.OfferChanges.cs,
  ProviderChanges.cs, GridChanges.cs and ParkingChanges.cs): the charging tariff offers of charging station operators
  and e-mobility providers, the EVSE, charging station and charging pool groups of e-mobility providers, the grid
  connection points of grid operators, the parking garages, spaces, sensors, space templates, space groups and products
  of parking operators and the parking spaces of charging station operators. Added to the party an `Add` names as its
  parent, found by its identification as its type compares it, e.g. a parking product with case, the properties a change
  set may change, in the words of WWCP_POI3; with their timestamps, but a grid connection point and a parking product,
  which have none. Owned by the party embedding them (4.1), the offers by keys that may sign `tariffs`, the others
  `infrastructure`; a grid connection point by its maintainer, its maintainer changed by it, its grid operator or the
  identity keys of the roaming network operator; also after the earlier changes of the change set, which may add or
  remove them or their party. 0.2.0 refused them as not supported. Of 107 change sets probed against WWCP_POI3 at
  `d1c41ca` (`CreateChangeSet`), the 50 it takes lead to the same content here, and the 57 it refuses are refused here
  too, 34 in the same words; the others in the words of the entity read again without `Change N:`, of the change as
  WWCP_POI3 parses it, or of the written form, where WWCP_POI3 names a property of infrastructure a change set may not
  change.
- The `effectiveLastChanges` of a snapshot are read as WWCP_POI3 reads them (`TryTakeEffectiveFloors`,
  POIEffectiveLastChange): absent or `null`, or an array of `{entityType, entityId, lastChange}`, a JSON-LD context only
  its own, the timestamp in a form `DateTimeOffset` reads; refused otherwise in its words, "The effective last changes of
  a snapshot must be a JSON array!", "Invalid effective last change '{…}' of a snapshot!". 0.2.0 took any. They are the
  floors of the `lastChange` of effective members POI_API keeps at runtime (SPECIFICATION.md 8.8, point 3), found again
  for what a change set changes; the effective tree takes the `lastChange` of an effective member without them (8.1),
  as WWCP_POI3 does (`EffectiveChargingPoolsOfTheContent`), so this library reads them and keeps none.
- The preconditions of a change set hold, as WWCP_POI3 checks them (`preconditions.ts`; RoamingNetwork.Preconditions.cs,
  SPECIFICATION.md 4): each names the ETag an entity still has in the version the change set is applied to, after its
  `beforeETags` and before its changes, over the entity as the roaming network embeds it, with everything it embeds, its
  canonical JSON or its deterministic CBOR, in the hash algorithm it names. The entity is found by its type and
  identification as its type compares it, e.g. `DEGEFP1` as `DE*GEF*P1`, among the entities a change set addresses on
  their own (`Flatten`), not a model, which is unique within its manufacturer only, as in WWCP_POI3. Refused otherwise in
  its words, "The change set does not fit this version of the roaming network: Precondition 0: the ChargingPool
  'DE*GEF*P1' changed, it no longer has the ETag json:sha256:hex:…!", and a precondition not read as it reads one in a
  change set, "Invalid precondition 1!". 0.2.0 refused change sets with preconditions as not supported. Of 79 change sets
  with preconditions probed against WWCP_POI3 at `d1c41ca`, ETags of 40 entities of every kind among them, all are taken
  and refused alike, 70 in the same words, the others refused when read, where the probe reads a precondition on its own.
- A change set changes elements, as WWCP_POI3 applies them (`elements.ts`, `apply.ts`; POIElements.cs and
  RoamingNetwork.ElementChanges.cs): `AddElement`, `RemoveElement`, `ReplaceElement`, `UpdateElementProperty` and
  `RemoveElementProperty` address an element of a property of an entity by their element path, e.g.
  `chargingConnectors['1'].format`, an element of an array by its identification, as the type of the identifications of
  the property compares them, e.g. `EVSEIds` without case, any other ordinally; an added element where the ordinal order
  puts it, in `templateIds` at the end; an array left without elements removed. Each amounts to the `UpdateProperty` or
  `RemoveProperty` of the property its path starts with, checked and owned as that change (4.1), its old value compared
  with the element, or the property of the element, it addresses; keys and tree hash algorithms are changed as a whole
  only. Element changes WWCP_POI3 does not make are refused when the change set is read: an element change without an
  element path, another change with one, a new value of JSON `null`, of each kind of change what it does not take, e.g.
  an `AddElement` with an old value, a segment of a path without a property name or with an empty identification.
  0.2.0 refused element changes as not supported. The properties of charging pools, stations, EVSEs, tariffs, groups and
  templates a change set may change are those of WWCP_POI3 (RoamingNetwork.InfrastructureChanges.cs), refused otherwise
  in its words, e.g. "the property 'chargingStations' of a charging pool can not be changed!", and an infrastructure
  entity is named as WWCP_POI3 names it, e.g. "the charging tariff 'DE*GEF*T_AC'". Of 108 element changes probed against
  WWCP_POI3 at `d1c41ca` (`CreateChangeSet`), the 47 it takes lead to the same content here, and the 61 it refuses are
  refused here too, 31 in the same words; the others in the words of the entity read again without `Change N:`, of an
  old value without the value found, or of a change as this library reads it. Of the 107 change sets of embedded
  entities probed before, 93 are now in the same words.
- The elements of the prices of a charging tariff in a price statement are written as a charging tariff holds them
  (SPECIFICATION.md 12.1, WWCP_POI3 `5a72313`, D18 of the conformance tests), as a version holds the elements of a tariff:
  an element, a price component or restrictions naming a property their type does not define, a number given as a text,
  the days of the week out of their order, the JSON-LD context of an embedded object are refused before the signature,
  "'elements[0].restrictions.maxStateOfCharge' of the prices of the charging tariff 'DE*GEF*T_DC' is not written as a
  charging tariff holds it: the content leaves it out!" under "Invalid price status of the price statement: ". A reader
  not knowing a restriction would else price a session where its signer did not. The written form knows the
  restrictions of an element now (`startTime` to `reservation`, as ChargingTariffRestrictions writes them): a version
  naming another one, e.g. `maxStateOfCharge`, is refused, which 0.2.0 took. The price evidence of a session whose
  statement names a restriction of OCPI, e.g. `max_kwh`, has invalid signatures now (`sessionPrice-conditional-price`).
  `poi-refusals.json` and `poi-verifier.json` of WWCPPOIConformanceTests `c540c7f` vendored, 290 vectors, 7 of them new;
  none deviates.
- `poi-histories.json` of WWCPPOIConformanceTests `bc4e5a0` vendored: the 13 replays this library left to WWCP_POI3
  (`notApplicable`) hold here as well and are replayed: the references a version holds, e.g. `station-*`, `meter-*`,
  `withdrawn-while-named-*`, checked since `813e1d7`, and the changes of the groups of a provider and of grid connection
  points, applied since `1946013`, each refused in the words of its reason. `tests/conformance.test.ts` 760.
- `poi-histories.json` of WWCPPOIConformanceTests `70deea0` vendored: 14 replays of the entities a party embeds, as
  `1946013` applies them, in `history-parties`: offers of an operator, signed for `tariffs`, not overlapping; an offer
  and groups of a provider, signed by the provider, not by the operator of the same prefix; a grid connection point
  handed on and named in one change set, by its new maintainer (csharp-review 9); parking data of a parking operator
  and the parking space of a charging station operator, each signed by its own party. `tests/conformance.test.ts` 774.
- `poi-verifier.json` of WWCPPOIConformanceTests `aef4b38` vendored, with the price evidence of sessions it makes itself
  (`tests/vectors/chargy/POIPrices`): the cases of `POIPrices` of ChargyWebApp `fc513cd`, every signature
  deterministic. 23 `sessionPrice-*` vectors check the same as before on them; `-foreign-tariff` and
  `-conditional-price` stay on the fixtures. Two new ones are taken: `-tariff-of-another-evse`, a genuine price of a
  tariff of the pattern `{operatorId}*T{suffix}` the EVSE does not name, of which none applies, and
  `-conditional-element`, an element restricted by `maxEnergy`, whose price is selected without a rate.
  `tests/conformance.test.ts` 776.
- Transparency software releases and certificates are identified under their owners, as WWCP_POI3 `045e180` checks it
  (SPECIFICATION.md 4.1, POI3-ISSUES.md S36, `ForeignTransparencySoftware`, `ForeignConformityCertificate`,
  `IsIdentifiedUnder`): the `@id` of a release is the `@id` of its manufacturer, a colon and a name without one
  (`GraphDefined:chargy-1.5.0`), of a certificate the `@id` of the body issuing it alike (`PTB:2026-0042`), the prefix
  compared without case, both trimmed as read. A version holding one identified otherwise is refused before releases or
  certificates given twice, in its words: "The transparency software release 'chargy-1.5.0' of the manufacturer
  'GraphDefined' is not identified as one of it: by 'GraphDefined:' and a name without a colon!"; so is a change set
  leading to one, after the unknown parking spaces and before the releases given twice. References name them as before.
  Of 38 versions and change sets probed against WWCP_POI3 at `045e180`, all are taken and refused alike, in the same
  words. `tests/releaseIdentifications.test.ts`.
- The test vectors of a new run of the C# examples, `tests/vectors/csharp-045e180` in place of `csharp-33447ac`: WWCP_POI
  `045e180`, examples A1 to A15, MakeProofs at `2026-11-05T19:46:00.000Z` (`tests/at.ts`). Releases and certificates
  under their owners (`GraphDefined:chargy-1.5.0`, `PTB:2026-0017`, `PTB:2026-0042`); example A15 names the EV Taler
  merchant of DE*GEF, so the head of epoch 2 is revision 11, while `QA.json` stays revision 8, as example A14 left it.
  With them `poi-history.json` (100 vectors), `poi-refusals.json` (296, 6 of them of S36), `poi-histories.json` (75
  replays, 8 of them of S36, the histories naming releases and certificates under their owners) and `poi-qidigital.json`
  of WWCPPOIConformanceTests `2d0780f`. The tests on QA hold the values of the new run; those WWCP_POI3 calculated of
  changed versions (element and embedded changes, preconditions, EV Taler) are calculated again by WWCP_POI3 at
  `045e180`, and this library takes the very same versions. `tests/conformance.test.ts` 794.
- Required signature roles, as WWCP_POI `12e993a` checks them (POI3-ISSUES.md S24): `requiredSignatureRoles` of a history,
  the roles a commit must be signed in, refused before it is applied where it has no signature in one ("The commit '…'
  is not signed in the role '…'!"), and once its signatures are verified where none of them is by a key the version it
  leads to lets sign in that role ("… by a key that may sign in it!", `keyMaySignIn`): in the role of the roaming
  network operator a signing key certified for it, in the role of a charging station operator a signing key of the
  operator its signer names; leaders and witnesses are the verifier's. So also the commit of a snapshot.
  `requiredCheckpointSignatureRoles`, the roles a checkpoint must be signed in ("The checkpoint '…' is not signed in the
  role '…'!"). A signed commit without a verifier is refused before it is applied, as WWCP_POI does. Signatures of one
  key in one role, e.g. the twin of an ECDSA signature (S11), are kept as given, each verified, and counted once by the
  holder or witness they are of, as WWCP_POI `f7b8643` reads them too (SPECIFICATION.md 5.4): it kept the first alone
  since `12e993a`, so a forged signature behind a genuine one of its key went unchecked. `tests/signatureRoles.test.ts`.
- A checkpoint is taken with the signatures that verify here, as WWCP_POI `399b7c8` takes it (POI3-ISSUES.md S39,
  SPECIFICATION.md 10.2): `verifyCheckpoint` of a history returns those of its signatures that verify, and the history
  keeps the first of each key and role of them; one that does not verify, invalid or by a key not trusted here, is left
  out, not refused, so that nobody blocks a checkpoint by adding a signature, and a witness trusted elsewhere and not here
  keeps none from it. The roles a checkpoint must be signed in are counted among them: before, a role of a signature
  `verifyCheckpointSignatures` passed over counted ("The checkpoint '…' is not signed in the role '…' by a signature that
  verifies here!", and why the first one was left out). `takeCheckpoint` and a snapshot of a checkpoint hold it with
  those only (`Checkpoint.withSignaturesOnly`). `verifyCheckpointSignatures` returns them as `verified`. The type of
  `verifyCheckpoint` is now `(checkpoint) => readonly RoleSignature[] | undefined`: `undefined`, every signature verifies,
  as before; a callback of a block without `return` is typed `void` and is no longer one.
- A signature of a commit or checkpoint is read as WWCP_POI3 reads it (`RoamingNetworkCommitSignature.TryParse`): its role,
  time, algorithm, key and value trimmed, its signer as given, and what it signs is what was read; refused when its role,
  signer, algorithm, key or value is empty or whitespace alone (`String.IsNullOrWhiteSpace`), and so is a signature of a
  change set whose algorithm, key or value is ("The … of a signature of … must not be empty!"). Before, this library took
  them, and a role padded with whitespace was not the role.
- Required signature roles probed against WWCP_POI3 at `12e993a`, `f7b8643` and `399b7c8` (`CheckSignatures` of a
  snapshot, `TryAppend`, `TryAddCheckpoint`), on QA of epoch 2: 1879 cases of roles required of a snapshot, a commit and
  a checkpoint, signed in every role, by keys of the roaming network operator, of DE*GEF and of nobody, by signers named
  in every form, with and without a verifier; a second signature of one key in one role, the same, forged or signed
  later; checkpoints verified by a rule leaving signatures out, forged ones before genuine ones among them; signatures
  read with texts empty, padded and of other types. At `399b7c8` all are taken and refused alike, the checkpoints held with
  the same signatures, the roles in the same words, signatures read refused in the words of this library. Stricter than
  WWCP_POI3 there, which took them: a signer given as a number, an `@context` or another property in a signature of a
  commit or checkpoint, and in the commit of a snapshot an algorithm its epoch does not name. WWCP_POI `b43ff1a` refuses
  them too (POI3-ISSUES.md S40), and `7c6f91c` refuses a signature read in the words of this library, a snapshot naming
  why its commit is refused: probed again at `7c6f91c`, all 1879 alike, word for word.
- `poi-refusals.json` and `poi-histories.json` of WWCPPOIConformanceTests `215023a` vendored, 806 vectors there, 13 of
  them new: 8 refusals of a signature of the genesis commit or of checkpoint 1 not in its one form (another property,
  `@context`, a signer as a number, a role of whitespace, a signedAt without milliseconds); a replay starting from the
  snapshot of the genesis of epoch 3, its commit signed with Ed448, which the epoch does not name; 4 snapshots of
  checkpoint 0 anchored with a signature that does not verify or a witness the trust anchor does not know (taken, S39), a
  key of one holder signing twice (refused) and with the other holder too (taken). None deviates.
- What a proof gives of a child array, as WWCP_POI `d35c780` tells it (S29): `givesCompletely`, whether an entity as a proof
  gives it has a child array completely, as an array or none, or pruned or partially; `sizeOf`, how many children it has,
  also where the proof gives only some or none of them. A size or index beyond what this platform holds, and an object as
  the identification of the roaming network, were refused already.
- No lastChange goes back, as WWCP_POI `12e993a` stamps a change set (SPECIFICATION.md 4, "Timestamps", POI3-ISSUES.md
  S5): with its createdAt, or the lastChange of the roaming network of the version it is applied to, where that is later,
  as the lastChange of the network, of what it changes, adds and embeds, and as the created of what it adds without one.
  Its keys are still checked at its createdAt; nobody is refused for it, only the ETags after it differ (`stampOf`). The
  after ETags of the element and embedded change sets and of the preconditions of the tests, created before QA, are
  those WWCP_POI3 at `12e993a` calculated for the very same changes (67 change sets, all alike). `poi-histories.json` of
  WWCPPOIConformanceTests `249d667` vendored: the three rebased change sets of `history-parties`, created at 08:06:30 on a
  head of 08:07:00, are stamped 08:07:00. `tests/lastChange.test.ts`: every change set of both epochs of QA, created
  before its version, stamped with its lastChange.
- EV Taler, phase 2, as WWCP_POI `c2d39e5` checks it (concepts/EVTaler.md 5 and 7, `src/evTaler`): the contract terms of
  a step of a session (`EVTalerContractTerms`: version 0, an order, an amount and a maximum fee as GNU Taler writes them,
  the merchant, its exchanges, the times, an auto refund) and their step in `extra.wwcp` (`EVTalerStep`: the roaming
  network, the EVSE, the session, the step after the order before, the EV Taler tariff, the price statement, what it
  covers, from step 2 on the signed meter value at the start, an object as OCPP 2.1 sends it), checked against the proof
  of the station: the operator's merchant and exchanges in the currency of the EV Taler tariff of the EVSE, the price
  statement current when the session began, each step following the one before, the signed start value verified with
  the measurement key of the meter or the station the proof gives, by a transparency software passed in; the amount of a
  step recalculated where the session is priced by one element of the simple profile (`EVTalerRates`), as System.Decimal
  calculates it (`NetDecimal`: 96 bits, 28 places, rounded half to even), rounded up to the minor unit. A `taler://pay`
  URI (`EVTalerPayURI`) names the merchant of the operator. The settlement statement (`EVTalerSettlement`), signed by the
  operator with a key that may sign `payments`, refused without both signed meter values, of the steps of the session,
  its energy and times those of the values, its price recalculated, half away from zero. Read and verified, not signed.
  Of 178 sessions, steps, pay URIs and settlement statements probed against WWCP_POI3 at `c2d39e5`, on station proofs it
  made, all are taken and refused alike, in the same words. `tests/evTalerSessions.test.ts`, on the proof of example A15.
- EV Taler: a step in minutes costs what it covers, rounded up to the cent, not a cent more, as WWCP_POI `a374855`
  calculates it: the quantity multiplied by the price of an hour before it is divided by 60. A decimal holds no rate of a
  minute such as 0.40 / 60 exactly, and rounding up took its last digit for a cent: 60 minutes at 0.40 EUR an hour were
  0.41 EUR, 30 minutes 0.21 EUR. Found by the probe of this port. The 178 cases probed again against WWCP_POI3 with
  `a374855`: all alike.
- `hermodURL` as Hermod reads a URL: no `_` in host names, an empty port, an IPv6 address checked.
- Reading a version takes about two to three times as long as with 0.2.0, e.g. 1.0 to 1.3 s for 3204 charging pools of
  12816 EVSEs, each energy meter with a P-256 key of its own, where 0.2.0 took 0.4 s. A check of a version finds the
  members of the operators in their order, their effective charging stations and energy meters and the charging stations
  parking spaces name once (`whileChecking`); the identifications read of texts and the measurement public keys checked,
  the last 65536 of each, are remembered for the next version too, as a history names most of them again. A key of P-256
  takes about 20 µs, a key of RSA about as long as one exponentiation with its modulus, a certificate of ECDSA a few
  milliseconds.


### Migration

- Versions WWCP_POI3 refuses and 0.2.0 took are refused now, in the words of WWCP_POI3; of the probed versions and the
  test vectors, none WWCP_POI3 takes. Messages of refusals checked by their text change where 0.2.0 worded them on its
  own, e.g. a roaming network with keys of its own.
- A price statement whose price status 0.2.0 took and WWCP_POI3 refuses, e.g. naming the charging tariff
  `DE*POI*FOREIGN`, is refused before its signature is looked at.
- A charging pool or a charging pool template naming its time zone by a Windows name, an abbreviation or in another case
  than the IANA time zone database, which 0.2.0 took, is refused: it names it as the database writes it, e.g.
  `Europe/Berlin`.
- `HistoryOptions.verifyCheckpoint` returns the signatures of the checkpoint that verified, `readonly RoleSignature[]`,
  or `undefined` for all of them, e.g. `checkpoint => verifyCheckpointSignatures(checkpoint, trust, options).verified`.
  A callback of a block without `return` no longer compiles; one that throws still refuses the checkpoint. A history,
  `takeCheckpoint` and a snapshot of a checkpoint hold it with those signatures only, its identification the same: what
  an app keeps of a checkpoint it took may hold fewer signatures than it was given (S39).
- `Change.elementPath` is an array of `ElementPathSegment`, `{propertyName, elementId}`, in place of the JSON objects
  given, and `ChangeSet.preconditions` an array of `Precondition`, `{entityType, entityId, eTag}`, both read as WWCP_POI3
  reads them; the JSON of a change and of a change set stays in its `json`. Both types are exported, and so are
  `MerkleTreeHead`, `PrunedTree` and `TreeNodeKind`, which the API used already.
- A signature of a commit or checkpoint is read in its one form: its role, signedAt, algorithm, key and value trimmed,
  and refused where one of them or its signer is empty or whitespace alone, where its signer is not a text, or where it
  names an `@context` or another property; so is a signature of a change set whose algorithm, key or value is empty.
  Producers write each signature in this form, as WWCP_POI `7c6f91c` reads it too.
- A change set created before the `lastChange` of the version it is applied to is stamped with that `lastChange`, not
  with its `createdAt` (S5): the version it leads to, and so its after ETags, differ from those 0.2.0 calculated, and a
  producer calculates them as WWCP_POI `12e993a` does. A change set created after its version, the usual case, is stamped
  with its `createdAt` as before.
- A transparency software release is identified under its manufacturer, `{manufacturer}:{name}`, and a certificate
  under the body issuing it, `{body}:{name}`, e.g. `GraphDefined:chargy-1.5.0` (S36): a version or change set
  identifying one otherwise, which 0.2.0 took, is refused.
- The prices of a charging tariff in a price statement are written as a tariff holds them (D18): a statement naming a
  property their type does not define, e.g. the OCPI restriction `max_kwh`, is refused before its signature, and the
  price evidence of a session holding one has invalid signatures. A version naming a restriction outside `startTime` to
  `reservation`, e.g. `maxStateOfCharge`, is refused.
- A snapshot whose `effectiveLastChanges` WWCP_POI3 does not read, which 0.2.0 took, is refused. Change sets 0.2.0
  refused as not supported, of the entities a party embeds, with element changes or preconditions, are applied now.
- Reading a version takes two to three times as long as with 0.2.0, about a second for 12816 EVSEs. The package is
  larger, 3.7 MB unpacked where 0.2.0 was 2.2 MB, of it `dist/index.js` 0.9 MB and its source map 2.3 MB.
- `@vanaheimr/cose` requires ^0.15.0 and `@vanaheimr/metrological-cbor` still ^0.12.0: keep both ranges aligned in
  consumers that use them directly. The minimum runtime remains Node 22.18, and the package remains ESM-only. Without
  Temporal, on Node 22 and 24, a time zone Intl names by another name is taken in any case, e.g. `Asia/KOLKATA`, which
  it names `Asia/Calcutta`; Node 26 takes it only as the database writes it.


## 0.2.0 (2026-11-02)

Shared trust and session verification APIs, previously delivered as the unpublished 0.1.2-dev.0 development candidate.
The experimental evidence and delegation profiles described below remain experimental in this release.

- Shared association of an EVSE, its energy meter and its key, with an explicit normalization of SubjectPublicKeyInfo
  and COSE P-256 keys and a conservative freshness of the observation; no claim of a historical association.
- Historical meter evidence per reading, and checkpoints verified under the current local authorization.
- Prices bound to a session, their publication and their rates checked apart.
- A shared comparison of authenticated versions: rollback and fork constraints the caller keeps durably, historical and
  current versions told apart, gaps filled, a change of the epoch refused unless verified.
- The charging document keys of a CPO, an authority of their own; experimental delegation of a policy signed by two
  quorums, historical timelines of authorities, and verified epoch continuation and profiles.
- Experimental receipts of a public retrieval of prices, a policy of witness organizations, networks and clocks of
  its own, restrictions of key usages and a conservative result before the signed start; no witness authorized
  automatically, no claim of the actual start or of the consent of the customer.
- COSE and Metrological CBOR on ^0.12.0, so that direct and transitive consumers share one codec; existing proof and
  signature fixtures remain valid.
- `trustPolicyId` is the SHA-256 of the canonical JSON of `{network, holders, minConsensus, urls}`, the URLs as a WHATWG
  URL serializes them without trailing slashes, in their ordinal order, as WWCP_POI3 calculates it
  (`TrustTransition.PolicyIdOf`); in place of their `JSON.stringify`, whose order of properties and escapes are those of
  JavaScript, so that every implementation calculates the same. Every policy identification changes: decisions an app
  keeps under one are made again, and transitions are signed again.
- A commit is refused without its `json`, `cbor` and `effectiveTree` ETags (SPECIFICATION.md 8.3), as WWCP_POI3 refuses
  it; the epoch change of `tests/vectors/trust-transitions.json` names the ETags of its versions.
- `trustTransitions.ts` and `documentKeys.ts` with the license header and in the layout of the other sources.


### Migration

- Commits must name all three version ETags: `json`, `cbor` and `effectiveTree`. A commit accepted by 0.1.1 with
  only an effective-tree ETag is now refused. Producers must generate the complete ETags and sign the resulting commits
  and checkpoints again; do not edit previously signed documents or silently repair an archived original.
- When moving from the unpublished 0.1.2-dev.0 candidate that used `JSON.stringify` for policy identity, recompute
  `trustPolicyId` from canonical JSON. Reconfirm local decisions under the new identity and regenerate and sign affected
  trust transitions. Retain old observations and original evidence; a changed policy identity must not erase known forks
  or rollbacks. Candidates already using canonical JSON keep their policy identities.
- COSE and Metrological CBOR both require ^0.12.0. Keep both dependency ranges aligned in consumers that use them directly.
- The minimum runtime remains Node 22.18, and the package remains ESM-only. Local trust decisions, durable observation
  storage and independently authorized witness policies remain the caller's responsibility. No production trust roots
  or witness service are bundled.


## 0.1.1 (2026-10-31)

`TrustContext`, for apps that import a trust anchor before they trust its keys. `TrustContext.evaluate` checks a key
statement against the identity keys of a trust anchor the app trusts locally and reports its signatures, signers, quorum
and validity apart (`TrustEvaluation`); a context only when all of them hold, `TrustContext.create` throws otherwise.
The context keeps the holders of the trust anchor and its quorum, and binds the roaming network, its operator, the
signed key statement and the time of the evaluation. `OperatorTrust.of` and `fromOperatorJSON`, `verifyVersion`,
`verifyChargingStation`, `ChargingStationProof.verify` and `verifyCheckpoint` take it in place of a trust anchor; given
a trust anchor, they verify as before. The app keeps storing and showing its decisions and creates a context from its
current decisions for every verification. Tested with genuine signatures, the proofs of the conformance tests and in
Chromium.

S31 and S32 of WWCP_POI `d6b0127`. A release keeps its version: a new version is a new release, so that a
certificate naming a release names the version that was assessed. A change set updating or removing the `version` of a
transparency software release is refused, and so is one removing a release and adding it again with another version,
after its last change (`ChangedTransparencySoftwareVersion`; versions compared trimmed and without case, as
`TransparencySoftwareVersion` compares them). The `notifiedBodyNumber` and `notifiedFor` of a conformity assessment
body are the roaming network operator's, which vets the body, also once the body has keys: a body issuing a
certificate under a legislation the same change set adds to its `notifiedFor` signs it together with the operator. A
number names one body, in every version and after every change set (`DuplicateNotifiedBodyNumber`).
`tests/releasesAndBodies.test.ts`, after `A_release_keeps_its_version` and
`The_roaming_network_operator_says_what_a_body_is_notified_for`.

A conformity assessment body is refused as its constructor in WWCP_POI refuses it, in its words and order: a
`notifiedBodyNumber` not of four digits (nothing after them, also no line feed, since WWCP_POI `f53d220`), a legislation
of `notifiedFor` empty or given twice (with case), a certificate issued under a legislation it is not notified for
(exactly as written, its certificates in the ordinal order of their identifications), each wrapped as WWCP_POI wraps it,
e.g. "The given JSON representation of a conformity assessment body is invalid: The certificate 'PTB-2026-0042' is issued
under the legislation 'CRA', which the conformity assessment body 'PTB' is not notified for! (Parameter 'Certificates')";
before them a `notifiedBodyNumber` that is no text and a `notifiedFor` that is no array of texts. A version is refused
for what WWCP_POI refuses of an entity as it reads it before what it refuses of the network made of them, the
identifications unique within the network last. Checked against WWCP_POI3 itself, on 33 versions of QA: the same, but
for two refusals of one body at once, a key and its number. In a change set WWCP_POI names the change ("Change 0: …"),
this library refuses the version it leads to.

The four vectors of WWCPPOIConformanceTests `d4a4928` vendored, `poi-refusals.json` of 93 vectors: a key of a party
whose `notAfter` is written with an offset, as a date only or as null, and one whose key is another CBOR of the same
COSE key. WWCP_POI refuses them too since `a425530` (D13 there, SPECIFICATION.md 2, Written forms), as this library did;
the key not in deterministic CBOR now in its words: "Invalid COSE key: Invalid deterministic CBOR: the key of the public
key '…' is not written as the deterministic CBOR of its COSE key!"


The four vectors of WWCPPOIConformanceTests `ad7c73e` vendored, `poi-refusals.json` of 97 vectors: a conformity
assessment body as its constructor in WWCP_POI checks it, a certificate issued under a legislation it is not notified
for, a notified body number of three digits, a legislation notified for empty, one given twice (D14 there, found against
`1f914ac`, fixed by `4ff1fc2` here).

The legislations a conformity assessment body is notified for are refused unless written in their ordinal order, as
WWCP_POI writes them (Achim's decision of 2026-10-29, as D13 decided it for keys): WWCP_POI takes another order and
writes it sorted, which written again would be another text than the one hashed. Refused as the body is read, before
what its constructor checks, in the words of this library: "The legislations the conformity assessment body 'PTB' is
notified for are written in their ordinal order!"

The four vectors of WWCPPOIConformanceTests `012ce9d` vendored, `poi-refusals.json` of 101 vectors: a conformity
assessment body as the content holds it, notified for legislations out of their ordinal order, with a notified body
number that is no text, with a notifiedFor that is no array of texts, and with the number of another body. WWCP_POI
refuses the order since `8108522`, in the words of this library.

WWCP_POI `f53d220`: its regular expressions end with `\z`, no longer with `$`, which in .NET matched before a last line
feed as well. A notified body number "0102" with a line feed is refused, which this library had taken as WWCP_POI took
it; a certificate timestamp with a line feed after its offset was refused here already, as every check of this library
ends at the end of its text.

The content as WWCP_POI writes it (SPECIFICATION.md 2, Written forms): what WWCP_POI takes of a version and writes otherwise
is refused, as written again it would be another text than the one hashed (Achim's decision of 2026-10-29, as D13
decided it for keys and 9decdb5 for the legislations a body is notified for). Of every entity, `notWrittenAsHeld`, as a
version is read, after everything WWCP_POI refuses of it, so that its words come first: what the content orders
(its ordered lists, `POIJSON.OrderedIds`, entities, keys, exchanges) out of its ordinal order, the texts of an ordered list
untrimmed, a list WWCP_POI writes only with an element given empty (about ninety; not the versions, releases and energy
meters of a certificate, the elements of a price, the exchanges of a merchant, the identity keys of a key statement), a
property given as null, an embedded object naming a JSON-LD context, a text in languages not naming each language as
Styx writes it, in lower case, with a text, a timestamp not UTC to the millisecond; custom data held as given. Of a key of
a party, a property WWCP_POI does not read; of an EV Taler merchant and its exchanges, such a property, a base URL not as
Hermod writes it, trimmed and with its scheme, and a currency not by its code. In the words of this library, e.g.
"'chargingStationOperators[0].chargingPools[1].paymentOptions' is not written as the content holds it: its elements are in the
order the content holds them in!". The new values of a change set are checked by the same rules (`asGiven`), as
WWCP_POI refuses a new value the content holds otherwise, "e.g. an empty array written as none". Found by probing
WWCP_POI3 at 8108522 with 201 versions of QA: of the 20 it takes and writes otherwise this library took all, and
refuses all now; every one it takes as given is taken, every one it refuses refused, and every version of the frozen run
is written as the content holds it. `tests/writtenForm.test.ts`.

What the constructor of the roaming network refuses, of a version, in the words of WWCP_POI: as an argument of its
parameter, which its TryParse names, e.g. "The given JSON representation of a roaming network is invalid: The notified
body number '0102' of the conformity assessment body 'PTB' is the one of the conformity assessment body 'BSI' already!
(Parameter 'ConformityAssessmentBodies')", in its order (the groups of providers and the offers before the releases): the
identifications unique within the network, and the key statement and the certificates of the roaming network operator
(`KeyStatementError`, 'Operator'), its key statement of another network now before its certificates. After the last change
of a change set they are named bare, in the order WWCP_POI checks them there (`RoamingNetwork.afterChangeSet`). The
golden vectors held the inner words only. Checked against WWCP_POI3 at 8108522 on 10 versions of QA.

The roaming network operator, its key statement and the certificates of its signing keys in the words and order of
WWCP_POI3 (the TryParse of `RoamingNetworkOperator`, `RoamingNetworkKeyStatement` and
`RoamingNetworkSigningKeyCertificate`), e.g. "A key statement requires its minConsensus, a whole number from 1 to 255!",
"Invalid key in the identityKeys of a key statement!", "A signing key certificate requires the signingKey it certifies!";
what this library refuses besides (properties it does not know, identity keys out of their order) after them. What the
constructor of the operator refuses as an argument of it, "The given JSON representation of a roaming network operator is
invalid: …": a certificate by the same identity key given twice, which this library took, a signing key certified in two
forms, a key both a signing and an identity key, a quorum its keys do not have; the holder of a key as it names it ("the
holder 'BetaOrg'"). The tree hash algorithms of a roaming network as `POITreeHashAlgorithms` names them, four refusals for
the one of this library. An entity without its identification as Styx refuses it, "Missing JSON property '@id'!", which
this library took but of the roaming network and its operator (`invalidIdentification`, first of all), and one of another
JSON type in the words of the kinds WWCP_POI3 refuses it of ("Invalid 'charging pool identification'!"). Certificates and
the versions of stations, meters, their templates and models without the prefix this library gave them ("The certificate
'…': "), as WWCP_POI3 names them, with the parameter its constructor names ("(Parameter 'Versions')", 'HardwareRevisions',
'FirmwareVersions', 'Legislation', 'NotBefore', 'EnergyMeters'), a version twice in a model as an argument of the model; a
certificate without its identification, of a certified meter a model of another JSON type, in its words.

Of the written form also, as WWCP_POI3 takes and writes it otherwise: an entity without its lastChange, which it writes as
its created; a party without its name, which it makes up of its kind and identification ("Charging Station Manufacturer
'GraphDefined'"); a text in languages without a language, but the name of a charging station operator, which it writes
so; the releases of a certificate and the URLs of an open source license left out, which it writes also empty; the energy
meters of a certificate given empty; an identification and the type of a charging connector given as a number.

Probed against WWCP_POI3 at 8108522 with 617 versions of QA, of every kind of object a property it does not read, every
property of it removed and given in another JSON type, the tree hash algorithms and the quorum of the operator, and 10
of certificates and models: none it takes as given is refused here; of what it refuses, this library refuses all in its
words but 20, of what it takes and writes otherwise all but the properties it does not read (25 kinds, which it leaves
out). Not ported yet: properties of another JSON type or missing that WWCP_POI3 refuses (168, in the words of every kind)
and the references it checks (23, of templates, tariffs, members, manufacturers, models, releases and certificates).
`tests/operator.test.ts`, and in `writtenForm`, `identifications` and `certificates`.

The 27 vectors of WWCPPOIConformanceTests `1c36c6d` vendored, `poi-refusals.json` of 128 vectors: versions not written as
the content holds them (`version-held-*`), the 20 versions WWCP_POI3 at 8108522 took and wrote otherwise and more of their
kinds (bodies, keys, payment options and exchanges out of their order, an untrimmed payment option, lists given empty, a
property given as null, embedded JSON-LD contexts, texts in languages not as Styx writes them, a timestamp with an offset,
properties of keys, merchants and exchanges not read, URLs and currencies not as written), ten with their eTags as
published, their reasons in the words of this library, which refuses them since `5c534d4`. WWCP_POI refuses them as well
since D15 of WWCPPOIConformanceTests, fixed there in `1c36c6d` (SPECIFICATION.md 2: a reader MUST refuse a version not
written so).

The written form as WWCP_POI3 refuses it since WWCP_POI `3de830a`, which writes a version again and walks both
(RoamingNetwork.WrittenForm.cs, FirstNotWritten): `notWritten` walks a version in that order and in those words, the
reasons of this library, which WWCP_POI took over, and two of its own. "the content leaves it out", of a property given
that WWCP_POI does not write: of every entity a property its type in WWCP_POI3 neither writes (ToJSON) nor reads
(PropertyKeys), drawn from it at `3de830a` for 33 kinds and checked against the 605 versions it wrote in the frozen run
and the probes, of a key statement, its signatures, a certificate of a signing key, a coordinate, a price component and
a public key of a meter as well; `dataLicenseIds`, which a version names completely (`dataLicenses`), a license it does not know
in its words; a text in languages without a language WWCP_POI reads. "the content holds it as '…'", of a value it writes
otherwise, by the path of that value: the lastChange of an entity naming none (its created), the name of a party naming
none (not of grid and parking operators), the lists it writes also empty, an identification given as a number, texts
its types write trimmed (identifications, references, currencies, versions, e-mail addresses, URLs), URLs with the
scheme https, the identification of a charging station operator in upper case, the role of a meter, the legal status of
a release and signature methods as they are named, coordinates as doubles (50.92710 as 50.9271; quantities keep their
decimals). Of a release and its licenses, a certificate and the meters it was issued with, a property they do not read
as WWCP_POI2 refuses it ("Unknown property 'x'."). The roaming network and its operator compared without case and
trimmed, as their types read them, also of the key statement and the certificates, signed as read. Seven cases keep the
words of this library, refused where it reads them, before the written form, as WWCP_POI takes them over (Achim's
decision of 2026-10-30): a property of a key of a party, of an EV Taler merchant or of an exchange, the merchant base URL,
the base URL and the currency of an exchange not as written. Probed against WWCP_POI3 at `3de830a` with 1257 versions of
QA: none it takes is refused here; of what it refuses as written otherwise, all in its words but those seven.


## 0.1.0 (2026-10-29)

The first milestone: the examples A1 to A14 of WWCP_POI (commit `33447ac`) checked in TypeScript.

The findings of the review this port made of the C# implementation are cited as csharp-review N, N the number of the
finding in
[docs/csharp-review.md of WWCPPOIConformanceTests](https://github.com/OpenChargingCloud/WWCPPOIConformanceTests/blob/master/docs/csharp-review.md);
`docs/` of this repository held it up to `b9c786e`.

- Canonical JSON and deterministic CBOR of Styx; a lossless JSON parser keeping decimals as `System.Decimal` holds them.
- COSE keys, RFC 9679 thumbprints, signatures ES256/384/512, ES256K, ESP*, ESB*, Ed25519, Ed448, ML-DSA-44/65/87.
- Trust anchors (QR code, URL, JSON), key statements, certificates of signing keys; trust following the key statements
  of a history (`OperatorTrust.followedBy`).
- Roaming networks with their ETags, effective members and the effective tree; proofs of charging stations, attestations,
  the manufacturers and models of the station and its meters (`manufacturer`, `energyMeterModels`), the transparency
  software and certificates of their energy meters.
- Change sets with their owners' signatures, commits, linear histories, checkpoints, their proofs and signatures by the
  roaming network operator and by witnesses, archive segments; epochs, their final checkpoints and the genesis of the
  next one.
- Charging station and energy meter manufacturers, parties stating their models; transparency software manufacturers and
  conformity assessment bodies, parties holding their releases and certificates; the key usages `models`, `software` and
  `certificates`; energy meter templates and groups.
- Price statements, their chains, checkpoint trees and proofs; evidence of a charging session as the app of example A10
  keeps it (`parseEvidence`).
- The runtime status: status updates, frames of the WebSocket of a history, the runtime status of a snapshot.
- `POIClient`: the proof of a charging station and its prices, from the servers of a trust anchor.

Moving from the examples at `2d9511d` to `bbd4cbd` also made the ownership of changes the one of the C# implementation
where the port differed: identity keys of the roaming network operator counted for every change of a party, not only for
its keys; where it signs in place of a party without keys, its signing keys counted when they may sign `party`, not
when they may sign the usage of the change (csharp-review 13); its identity and signing keys counted alike for
everything it owns; and the signing keys of a party could not rotate its signing keys. The values of change sets are
kept in the order the C# implementation keeps them in (csharp-review 10).

Moving on to `801bbce`, the manufacturers became parties: the roaming network operator adds and removes them, they change
their own properties and state their models with a key that may sign `models`, every change of a model naming its
manufacturer. A change set changes only the properties of a party the C# implementation lets it change, so that the
models, releases and certificates of a party are not replaced as one of its properties by a key that may not sign them.
`forThisModel` of the transparency software of a meter asks for the version of the certificate among the versions of the
model as well.

Node.js 22.18 is the minimum, as of ChargyCore.TS: Node 20 has reached its end of life, and tsup 9, Vitest 5 and
ESLint 10 do not run on it. The code follows the ESLint rules of ChargyCore.TS; where a missing value used to be asserted
away, it is refused with a `POIError` saying what is missing. Tests of the bundle as published (its imports, its
declarations for TypeScript apps, the files `npm pack` takes) and of the library in Chromium join the tests in Node; GitHub
Actions run all of them on every push, and every night against floating dependencies, the newest codecs of Vanaheimr, and
the C# examples of WWCP_POI as they are.

The test vectors moved to WWCPPOIConformanceTests, which generates golden vectors - canonical JSON and CBOR, encodings,
the examples of section 6 of the specification, signed station proofs against a trust anchor, the documents of the run of
the C# examples, and documents to refuse - and runs them against this library and the C# implementation alike. This
repository vendors them in `tests/vectors` and runs them in `tests/conformance.test.ts`. The nightly check against the C#
examples of WWCP_POI master moved there as well.

The codecs of Vanaheimr are `@vanaheimr/cose` 0.10.0 and `@vanaheimr/metrological-cbor` 0.11.1: `@vanaheimr/cose` 0.9.0
brought a CBOR codec 0.10 of its own next to the 0.11 this library uses, so that an app installed two copies of it; now
there is one.

The digest of a price statement leaves its signature value out, as WWCP_POI does since `dbf39b0` (SPECIFICATION.md 12.1):
the SHA-256 of its signature input. The ECDSA twin `(r, n − s)` of a statement, which anybody can make of it, is the same
statement, of the same digest (csharp-review 2); `PriceStatement.sameSignedContent` is gone. The test vectors
are those WWCPPOIConformanceTests generates for it, with a new run of the C# examples at `dbf39b0`
(`tests/vectors/csharp-dbf39b0`).

The price statements of an entity are one chain in whichever spelling they name it, as WWCP_POI keys them since
`4680d99` (SPECIFICATION.md 12.1 to 12.3, `RoamingNetworkHistory.ChainOf`): by its type and its identification without
`*`, whitespace around it, or case (`priceStatementChainOf`, `PriceStatement.chain`), so that `DE*GEF*E1*1` and
`DE*GEF*E11` are one EVSE and a split view between them is seen. `follows` compares chains; `verifyPriceStatements`
refuses a statement naming an entity of the station otherwise than the roaming network does, before its signature is
looked at; `verifyCheckpointPriceStatements` refuses a checkpoint naming two statements of one entity and sequence with
different digests, in the order of its tree, both in the words of WWCP_POI. A sequence is at most 2^53 − 1
(`MAX_PRICE_STATEMENT_SEQUENCE`), as it was read here already. Not ported, as they bound what a server takes: a statement
more than 1,000,000 beyond the current one of its entity, and the statements a server keeps per operator for its next
checkpoint. The golden vectors hold both refusals (`tests/vectors/poi-refusals.json`, 75 vectors): the
statement of example A10 naming its EVSE as `DE*GEF*E11`, checked with the proof of its station
(`entityPriceStatement`), and checkpoint 4 naming a fourth statement of one sequence, in the other spelling and of
another price (`checkpointPriceStatements`, its control the checkpoint and its statements as published).

The holders of a quorum are counted as the trust anchor names them, as WWCP_POI does since `3e32f48` (SPECIFICATION.md
4.1, 8.6; csharp-review 1): a trust anchor names the keys per holder, the `@id` of its key or the array of the
`@id`s of its keys (`TrustAnchor.holders`; in the URL the holders separated by `,`, the keys of one holder by `;`).
`KeyStatement.verifyHolders` counts the holders as the verifier knows them and refuses a statement naming the trusted
keys otherwise; a station proof, `OperatorTrust` and the signatures of checkpoints count an attestation or a signature
for the holder of the trusted identity key that certified its key. A change set naming a key of a party with another
holder than before is refused.

A change set is identified by its content, as WWCP_POI does since `bc3b1bd` (SPECIFICATION.md 4, 5.2;
csharp-review 4): its `@id` is the SHA-256 of its canonical JSON with its `@context`, without `@id` and
signatures (`changeSetIdentification`), so that nobody commits another change set in the place of one. `ChangeSet.parse`
refuses a change set identified otherwise, and one naming change sets in `metadata.rebasedFrom` it was not rebased from;
`Commit.parse` reads the change set of a commit as well and refuses a commit with one parent whose change set has no
changes or the identification of a merge. The test vectors are those of a new run of the C# examples at `bc3b1bd`
(`tests/vectors/csharp-bc3b1bd`).

A change set gives its new values as the content holds them, as WWCP_POI requires since `80e4ccc` (SPECIFICATION.md 2,
4; csharp-review 10): a new value is applied as it is given, no longer written anew as the C# model would, and
one that names a JSON-LD context in what it embeds (custom data aside, which keeps it), gives identified elements, keys,
certificates or the lists of section 2 out of their order or twice, or a timestamp not UTC to the millisecond is
refused. An old value is compared as it is given. The test vectors are those of a new run of the C# examples at
`80e4ccc` (`tests/vectors/csharp-80e4ccc`).

An attestation gives its `validUntil`, at most 24 hours after its `signedAt`, as WWCP_POI requires since `be07037`
(SPECIFICATION.md 8.5, 8.6, 12.1; csharp-review 7): `Attestation.parse` refuses one without or valid longer
(`MAX_ATTESTATION_VALIDITY`), so that none is valid forever. The `signedAt` of an attestation or a price statement is the
choice of its signer: the signing key of an attestation counts when it is valid when it attested and at the time the proof
is checked, and a price statement is current no longer than its key.

A version naming twice an identification WWCP_POI keeps unique within the roaming network is refused, as WWCP_POI refuses
it (`DuplicateGridConnectionPoint` to `DuplicateEnergyMeterTemplate` of RoamingNetwork.cs): grid connection points, energy
meters, parking garages, spaces, sensors, space groups, space templates and products, transparency software releases and
certificates, energy meter templates and groups, the EVSE, charging station and charging pool groups of operators and
providers, and charging tariff offers, compared as their C# types compare them, without case but parking products, the
groups by the prefix of their party, `DE-GDF` as `DE*GDF` (`duplicateIdentification`). `RoamingNetwork.parse` checks every
version it reads, also the one a change set leads to: before, an operator could add a group of the identification a group
of the provider of its prefix has, and its change set was taken with the after ETags this library calculates. The golden
vectors `version-twice-*` of WWCPPOIConformanceTests hold both implementations to it, refused in the same words (`reason`).

The roaming network operator signs in place of a party without signing keys, e.g. the certificates of a conformity
assessment body or the grid connection points of a grid operator not taking part, by a signing key that may sign
`party`, as the examples certify its keys, as WWCP_POI does since `36bb176` (SPECIFICATION.md 4.1; csharp-review 13):
`checkOwnership` counts its signing keys that may sign `party` besides those that may sign the usage of the change.
A change set taken before is taken still.

A change set naming `rebasedFrom` with a change, but an `Add` or `AddElement`, without `oldValue` is refused, as WWCP_POI
refuses it since `1717ee2` (SPECIFICATION.md 4; csharp-review 12): only old values tell that a change set
committed meanwhile changed what it changes, which such a rebase may have overwritten. One not rebased is read as before.
The golden vector `changeSet-rebased-without-old-value` holds both implementations to it.

A model of charging stations or energy meters names its `hardwareRevisions` and `firmwareVersions`, and a charging
station and an energy meter one `hardwareRevision` and one `firmwareVersion` of it, as WWCP_POI does since `7e0b0ac`
(csharp-review 16); a certificate (`ConformityCertificate`, the `certificates` of a conformity assessment body)
is for a model of charging stations or of energy meters, in the hardware revisions and firmware versions it covers, and
names its components, the transparency software and, of a station model, the energy meters it was issued with; a
station and a meter name the certificates of their models in `certificateIds`, and the `transparencySoftwareStatus` of
a meter names a release and its legal status, no certificate, as WWCP_POI does since `987fa26` (csharp-review 17).
Change sets change them, effective members take them of their templates, and a certificate is unique within the
network. `verifyChargingStation` gives the `certificates` the station and its meters name, each with `forThisModel`:
whether it is for the model, the hardware revision and the firmware version of what names it; the `transparencySoftware`
of a meter gives the certificates naming its release, no longer a certificate of its own. The test vectors are those of
a new run of the C# examples at `987fa26` (`tests/vectors/csharp-987fa26`).

A charging station signing measurements itself names its `serialNumber`, `transparencySoftwareStatus`,
`signatureMethods` and `publicKeys` as an energy meter does, and the `modelURL` of its model; an EVSE names its
`iso15118Certificate`, as WWCP_POI does since `52f1172`. Change sets change them; an effective station takes the model
URL, the releases and the signature methods of its templates besides its own, never the serial number, the public keys
or the ISO 15118 certificate of the single device; and a change set giving the releases of a station or a meter out of
the order of their identifications, or one twice, is refused. `verifyChargingStation` gives the releases the station
names among its `transparencySoftware`, proven by the certificates of the station; each entry names what names it,
`namedBy` as of a certificate, in place of `energyMeterId` (`NamedTransparencySoftware` in place of
`MeterTransparencySoftware`). The test vectors stay those of the run at `987fa26`: no station of its examples signs
measurements itself.

The first checkpoint of an epoch takes signatures of the algorithms of its epoch and of the epoch before, no other, as
WWCP_POI does since `65e658d` (SPECIFICATION.md 11.3; csharp-review 14): a history started by
`startNextEpoch` knows the profiles of the epoch it closed, one started from a snapshot those its `epoch` names as
`previousProfiles` (`History.previousEpochProfiles`), and those of the first epoch are the default ones; without them
it takes the algorithms of its own epoch alone. A snapshot of the epoch 2 naming profiles of the epoch before is refused.

A certificate the roaming network operator adds or changes in place of a conformity assessment body without signing keys
says so, `"statedBy": "roamingNetworkOperator"`, as WWCP_POI requires since `65e658d` (SPECIFICATION.md 4.1;
csharp-review 15): a change set adding or changing a certificate whose `statedBy` does not say who signs it, as
the version before has the keys of the body, is refused. `verifyChargingStation` gives each certificate with `statedBy`,
`ConformityAssessmentBody` or `RoamingNetworkOperator`, in place of `bodyHasKeys`, which could not tell them apart once
the body had keys. The test vectors stay those of the run at `987fa26`: none of its examples has a third epoch or a
certificate stated in place of a body.

A version naming a hardware revision, firmware version or serial number WWCP_POI refuses is refused, read or led to by a
change set, as WWCP_POI reads them since `c31e5e3` and `3672b06` (`HardwareRevision`, `FirmwareVersion`,
`SerialNumber`): a text as it is given, not empty and neither beginning nor ending with whitespace as `Char.IsWhiteSpace`
tells it, of charging stations, energy meters and their templates, of the models of their manufacturers, and of
certificates and the energy meters they were issued with, each once in a model, a certificate and such an energy meter
(`ModelVersions.Of`), in the words of WWCP_POI (`invalidVersionText`, which `RoamingNetwork.parse` checks with
`duplicateIdentification`, and for certificates `invalidCertificates`, below). Whether one is of the model of what names
it stays with the references, which this library
leaves to WWCP_POI. The test vectors stay those of the run at `987fa26`, whose versions name none it refuses; the vectors
`version-text-*` of WWCPPOIConformanceTests, its head so changed, hold both implementations to it, refused in the same
words (`reason`).

The golden vectors of WWCPPOIConformanceTests hold, besides the run of the C# examples, small histories it signs itself
(`tests/vectors/poi-histories.json`), replayed step by step in `tests/conformance.test.ts`: who signs in place of a
party without keys, who states a certificate, old values and rebases, keys expired and removed, new values as the
content holds them, `lastChange` of what embeds a change, and three epochs (csharp-review 3, 8, 10, 12 to 15). Ten of
them - the references a version holds, the groups of e-mobility providers, grid connection points - this library
leaves to WWCP_POI, and does not run. They found a deviation of this library (D8 of WWCPPOIConformanceTests): a change
set signed, besides by its owner, by a key of a party not valid at its `createdAt` was taken here, and refused by
WWCP_POI. Every signature by a key of a party of the version is now by one valid at the `createdAt` of the change set,
also one besides the signatures of the owners, refused otherwise in the words of WWCP_POI (`TryGetSigners`); only a new
identity key, which proves its possession, may be one valid later (SPECIFICATION.md 4.1).

A version naming a certificate WWCP_POI refuses to read is refused, read or led to by a change set, as
`ConformityCertificate` and `CertifiedEnergyMeter` of WWCP_POI read them (`src/network/certificates.ts`,
`invalidCertificates`, which `RoamingNetwork.parse` checks after `invalidVersionText`): for exactly one model, with its
manufacturer; at least one hardware revision and one firmware version, also of each energy meter it was issued with, as
an object of its manufacturer and its model; an absolute `documentURL`, a legislation not empty, timestamps with an
explicit offset, `notBefore` not after `notAfter` to the tick; at least one release, each once (compared ordinally once
trimmed, as WWCP_POI does), none both verified and compatible (compared without case); energy meters of a charging
station model only, each model once, compared without case. Refused in the words and in the order of WWCP_POI: first
what it reads as the arguments of a certificate, by their path, then what its constructor checks. Its versions as
texts moved there from `invalidVersionText`, in the same words. The vectors `version-certificate-*` of
WWCPPOIConformanceTests found that this library took all of them (D9) and hold both implementations to it. Whether a
certificate's model, versions, releases and legislation are those of the network stays with the references, which this
library leaves to WWCP_POI; an unknown property, also of a certificate, this library does not refuse.

A history starts from a snapshot of another server only anchored in the trust anchor of the roaming network, fail
closed, as a peer of WWCP_POI starts since `ff2c56f` (SPECIFICATION.md 10.5, *Anchored*; `History.fromSnapshot` with
`SnapshotOptions`): a snapshot of a checkpoint by the checkpoint, signed in the role of the roaming network operator by
signing keys of as many holders as the trust anchor and the key statement of its version require, each certified by a
trusted identity key of its holder, valid when it signed and at `at` (`ChargingStationProof.verifyCheckpoint`, as
`Verify(Checkpoint, TrustAnchor)` of WWCP_POI); a snapshot of the head by the `attestations` it carries since then (8.5),
which must attest the root of its head as for a proof of the root (`ChargingStationProof.ofRoot`, as `VerifyHead` of
WWCP_POI). Without a trust anchor no snapshot is taken, unless the caller takes it `unanchored` explicitly, e.g. a genesis
whose key statement it verifies against the trust anchor itself; an archive segment replays its base so, anchored by the
checkpoint of its end. Before, a snapshot of the head carrying attestations was refused, and every snapshot taken
unanchored. An attestation of a snapshot that cannot be read is refused, not left out.

A signed commit or checkpoint, also the commit of a snapshot, is refused without a verifier of its signatures, as
WWCP_POI does (`CheckSignatures`): before, its signatures were taken unchecked when `HistoryOptions.verifyCommit` or
`verifyCheckpoint` was left out (O3 of WWCPPOIConformanceTests). `verifyCommit` checks the commit of a snapshot as well,
its version before unknown there (`before` undefined).

QI-Digital documents, the proof of concept of WWCP_POI (`WWCP_POI3/RoamingNetwork/QIDigital`, as of `6a0f96e`, which
example A14 uses), are read and checked, not signed (`src/qidigital/`): the digital calibration certificate of a charging
station or an energy meter (`DigitalCalibrationCertificate`), the digital certificate of conformity of a model or, of a
module of quality assurance, of the quality system of a manufacturer (`DigitalCertificateOfConformity`), and the digital
declaration of conformity of a model (`DigitalDeclarationOfConformity`). Each is refused in the words and the order of
WWCP_POI: only its own properties, its context, timestamps exactly as signed, numbers as numbers, what its constructor
checks after its properties were read. Its signature input and its digest are what WWCP_POI writes again of what it read
(`Content()`), not the text as given: numbers without trailing zeros, a whole one as an integer, identifications trimmed,
a charging station as `DE*GEF*S1`, `mainSigner` false, an empty list or text and a revision 0 as WWCP_POI writes them.
Checked against a roaming network as WWCP_POI checks them: the issuer a party of it, its key one that may sign the
document and valid when it signed and at `at`; the notified body with its number, notified for the legislation; the
model, its manufacturer, revisions and versions; the charging station or energy meter of a calibration certificate as it
is at runtime, with what its templates give it, and with the serial number the roaming network gives it, not the one the
certificate names (csharp-review 23). And against each other: a declaration and each certificate it names, a certificate
and the item of a calibration certificate it covers. A text in languages of no language, one that is no text and a
language given twice are refused, not left out, as WWCP_POI refuses them since `bbe8fb8`: left out, they would travel
unsigned with a signed document.
A URL is read as Hermod reads it as far as a document URL needs it: trimmed, https unless it names a scheme, of http or
https with a host.

The test vectors are those of a new run of the C# examples at `33447ac` (`tests/vectors/csharp-33447ac`), the first with
example A14: the QI-Digital documents of the meter of DE*GEF*E2*1 as WWCP_POI signed them, with ML-DSA-65 by the PTB and
EM-LAB and with ES256 by SAALE, are checked against QA as example A14 published it, refused changed in the words of
WWCP_POI, and written again as WWCP_POI wrote them. EM-LAB is a member of QA since, so the head is revision 8 of epoch 2.
`examples/validate-examples.ts` checks example A14 as its `Validate()` does, and starts from the snapshots of examples A4,
A5 and A11 anchored in the trust anchor, from the genesis and the live snapshot of example A12 unanchored, as the
examples do: since the anchored start it refused them.

The golden vectors hold the QI-Digital documents of example A14 too (`tests/vectors/poi-qidigital.json`), run in
`tests/conformance.test.ts` as WWCPPOIConformanceTests runs them against WWCP_POI: the four documents verified against
QA, the declaration of conformity against the certificates it names, both certificates covering the meter of
DE*GEF*E2*1, a calibration certificate of the charging station DE*GEF*S2, signed by the generator with a key QA patched
gives EM-LAB, and 38 refusals, each with its control, of documents or of QA patched. Both implementations refuse a text
of no language, or one that is no text (D10 there, fixed in WWCP_POI `bbe8fb8`), and the calibration certificate of a
station against one of another serial number, or of none (csharp-review 23).

EV Taler, phase 1 of the concept of WWCP_POI for paying for charging with GNU Taler (`concepts/EVTaler.md`), as of
`ec3dace`: a charging station operator names its merchant at a GNU Taler merchant backend and the exchanges whose coins it
accepts (`evTaler`, `evTalerMerchantOf`), refused where WWCP_POI refuses it and in its words: base URLs of HTTPS without
user, query and fragment, ending in '/', read as Hermod reads them; keys as GNU Taler writes them (`isTalerPublicKey`);
at least one exchange, each once, of an ISO 4217 currency of Styx and with a name. A change of it needs a signing key
that may sign the new usage `payments`. Payment options are an open set of names: any nonempty text, none twice whatever
its case, united with those of the templates of a charging pool without case; a charging pool or template naming EVTaler
needs the merchant of its operator, after the last change of a change set. An app reads the EV Taler tariff of an EVSE
and the exchanges in its currency from the proof of its station (`evTalerTariffOf`, `evTalerExchangesAt`), and what
drivers see, "EV Taler (Example Exchange, EUR)" (`paymentOptionName`). The JSON, the CBOR and the tree of a version with
a merchant are those WWCP_POI writes: `tests/evTaler.test.ts` holds the ETags WWCP_POI3 calculates of QA with the merchant
of its EVTalerTests. Not yet: golden vectors of WWCPPOIConformanceTests, and a station proof with a merchant as WWCP_POI
signs it (example A15 came after the frozen run). Nothing here takes or makes a payment.

The keys of the parties of a roaming network are read where it is read, as WWCP_POI reads them wherever it reads a
party (`POIPartyKeys.TryParse` and `Check`), in its words (D12 of WWCPPOIConformanceTests): before, a party's keys were
only read where they were used, so a version naming an unknown usage of a party's key was taken. Every key as
`POIPublicKey.parse` reads it, none twice, none both a signing and an identity key, no identity key naming usages; the
parties in the order WWCP_POI reads them, the charging station operators last; the identity keys of the roaming network
operator in the same words (`src/network/partyKeys.ts`). Checked against WWCP_POI3 at `ec3dace` itself, on 47 versions
of QA with keys valid and not, of every kind of party: 40 are read as WWCP_POI3 reads them, in the same words; 5 both
refuse, in other words of `POIPublicKey.parse` within the same wrapper (a key without identification or key, not
Base64, expiring before it becomes valid, of another JSON-LD context); 2 name a `notAfter` WWCP_POI takes and writes
otherwise (a date only, an offset), refused here as every timestamp not written as POI writes it. `poi-refusals.json` of
WWCPPOIConformanceTests vendored, 89 vectors: the 13 of EV Taler and `version-key-usage-unknown`, D12 closed.

A key is read in the words and order of `POIPublicKey.TryParse` of WWCP_POI (`POIPublicKey.parse`): its identification
and key as texts, then its JSON-LD context, then both given ("A public key needs its identification and its key!"); a
key .NET can not read as Base64 in the words of .NET, one it reads but writes otherwise as not canonical; "Invalid COSE
key: …", "A public key must not contain private parts!", "The holder of a public key must be a text!"; a key expiring
before it becomes valid where the constructor of WWCP_POI refuses it, after its holder and usages, before its
thumbprint. Checked against WWCP_POI3 at `ec3dace` itself, on 45 more versions of QA with keys valid and not: 34 in its
words. Still other words: a key of CBOR WWCP_POI3 can not read (the words of `@vanaheimr/cose` and
`@vanaheimr/metrological-cbor`, not of their C# originals), a timestamp both refuse ("Invalid value for 'not before'!"
there). Refused here, taken and written otherwise by WWCP_POI3: a key not in deterministic CBOR, a timestamp not written
as POI writes it, a `notBefore` or `notAfter` of null.

`poi-histories.json` of WWCPPOIConformanceTests `0734641` vendored: 8 replays of EV Taler in a history the generator
signs, who may sign the merchant of DE*GEF (a signing key for `payments`; the roaming network operator only in place
of a party without signing keys) and a charging pool naming EVTaler with and without it. A change needing signatures is
named as WWCP_POI names it, with the property it changes, e.g. "Change 0: UpdateProperty of the
ChargingStationOperator 'DE*GEF' ('evTaler') needs a signature by …".
