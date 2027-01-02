# WWCP POI 3: content, ETags, commits and signatures

This document specifies which bytes POI 3 hashes and signs, so that a client can check a version,
a commit or a signature without this library, and what a version tells where it gives something once
for many entities: templates, groups and offers (section 9). The examples in section 6 are checked by
`WWCP_POI3_Tests/SpecificationVectorsTests.cs`. Section 8 specifies proofs of single entities, e.g. of
one charging station, by a signed hash tree, checked against attestations. Section 10 specifies
checkpoints, the witnessed and lasting evidence of a history, section 11 epochs, a history going on under
new algorithms, section 12 price statements, the signed evidence of prices at runtime, section 13 local
trust contexts and compact trust transitions, and section 14 session, meter and price publication
verification.

The words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.


## 1. Canonical JSON and deterministic CBOR

POI uses the two byte representations of a JSON document that
[Styx specifies](https://github.com/Vanaheimr/Styx/blob/master/Styx/Illias/JSON/README.md):

- **canonical JSON**: properties ordered by UTF-16 code units, no whitespace, decimals keep their
  decimal places (`1.50` stays `1.50`), Styx's string escaping;
- **deterministic CBOR**: the CBOR of the JSON document, RFC 8949 core deterministic encoding,
  decimals with decimal places as decimal fractions (tag 4), numbers without decimal places as
  integers.

Whoever reads JSON in order to hash it again MUST read numbers with a fraction as decimals and
strings as strings, never as points in time. A number with a fraction or an exponent that a decimal
cannot hold as written - more than 28 decimal places, as `1e-30`, or a mantissa above 96 bits -
MUST be refused, not rounded; so MUST an object that names a property twice. And so MUST what RFC 8259
does not call JSON, though a lenient reader takes it: a trailing comma, a comment, single quotes, a name
without quotes, `01` and `0x10`, a raw control character in a string, and a second value after the first.
A JSON document is UTF-8: a reader MUST refuse bytes that are no valid UTF-8 - a lead byte without its
continuation bytes, an overlong form, a surrogate, a code point beyond U+10FFFF - with
`Invalid UTF-8 in JSON document!`, not read them as U+FFFD, so that two documents are never read as one text.

### 1.1 JSON-LD contexts

Every object of POI - an entity, a template, a group, a change set and its changes, a commit, a
checkpoint, an epoch, an attestation, a key or price statement, a proof, a WebSocket message - has a
JSON-LD context, `https://open.charging.cloud/contexts/wwcp/<type>`, its type in lowerCamelCase,
e.g. `chargingPool`, `roamingNetworkChangeSet`, `roamingNetworkCommit`; a proof's is `poiProof`.

- **Written on its own**, e.g. as the body of an HTTP response or a WebSocket message, an object names
  its context in `@context`, after its `@id`, in JSON as in CBOR.
- **Embedded** in another object, e.g. an entity in its parent, a change set in its commit or an item of
  a list, it does not; nor does what a change gives, as the content holds it embedded (section 4, "New values").
- **Hashed, signed or identified**, an object is written embedded: a change set, commit, checkpoint,
  attestation or statement is hashed and signed without its `@context`, and the content of a version
  (section 2) names the context of the roaming network only. The contexts change no ETag,
  identification or signature, and a history written before them stays valid.
- A reader MUST accept an object without `@context` and MUST refuse one with another.

A JSON text that is `null` is `null` in CBOR as well, never the empty text.


## 2. The content of a version

A version of a roaming network is identified by its **content**: its JSON representation as
`RoamingNetwork.ToJSON(Embedded: false, IncludeETags: false)` writes it.

- **Included:** `@context`
  (`https://open.charging.cloud/contexts/wwcp/roamingNetwork/v1`), `@id`, `name`, `description`,
  `dataSource`, `dataLicenses`, its operator `operator`, every embedded entity completely (operators with their pools,
  stations, EVSEs, connectors, energy meters, tariffs, templates, groups and offers; charging station manufacturers
  with their models; e-mobility providers with their groups and offers; grid operators with their grid connection
  points, energy meter templates and groups; parking operators; energy meter manufacturers with their models; transparency
  software manufacturers with their releases; conformity assessment bodies with their transparency software
  certificates; calibration laboratories with their accreditations), the brands of operators, pools,
  stations, EVSEs and RFID authentication modes, the `signingKeys` and `identityKeys` of its
  operator and of its parties, the key statement of its operator and the certificates of its signing keys
  (section 8.6), `created`, `lastChange`
  and `customData`.
- **Excluded:** `eTags`; the runtime status (admin status, status, energy status); the local
  revision counter; internal data.
- **Written forms:** the content holds every value as its entity writes it, read again; what a change set gives is what
  the content holds (section 4, "New values"). A reader MUST refuse a version written otherwise, as it refuses a new
  value written otherwise: read and written again, it would be another text than the one its ETags were calculated
  over by whoever wrote it, and two readers would disagree on whether it has them. Compared is its canonical JSON
  (section 1), the order of its properties aside, its `eTags` aside, and its `@context` where it names none; e.g. a
  list in another order, a text not trimmed, a language in upper case, a timestamp with an offset, a coordinate with a
  trailing zero, `null`, an empty list, a property its type does not define, the JSON-LD context of an embedded
  object, `dataLicenseIds` for `dataLicenses`, a `lastChange` left out. A key of a party (section 4.1) written
  otherwise - a timestamp in another form or `null`, a `key` in CBOR that is not deterministic - and the `notifiedFor`
  of a conformity assessment body out of its ordinal order, and the `accreditations` of a calibration laboratory
  written otherwise (4.1), are refused as the entity is read, also outside of a version. An implementation MUST write the values it gives so:
  - **Order:** the order of properties does not matter, as canonical JSON sorts them. Arrays are in the order the
    content holds them in, each element once (an element given twice is refused):
    - in the ordinal order of their identifications, as written: embedded entities, brands, charging connectors, energy
      meters and their `publicKeys`, `dataLicenses`, the `signingKeys` and `identityKeys` of a party;
    - in the ordinal order of their texts, as written: lists of identifications (e.g. `EVSEIds`, `chargingStationIds`,
      `chargingPoolIds`, `chargingTariffIds`, `energyMeterIds`, `parkingSpaceIds`, `certificateIds`,
      `acceptedEMobilityProviderIds`, the groups and parties an offer names, `verifiedTransparencySoftwareIds`,
      `compatibleTransparencySoftwareIds`) and of predefined values (`facilities`, `paymentOptions`, `uiFeatures`,
      `features`, `parkingRestrictions`, `services`, `standards`, `nutsCodes`, `vehicleTypes`, `euVehicleCategories`,
      `paymentMeans`, `paymentBrands`, `signatureMethods`, `connectorTypes`, `measurands`, `notifiedFor`, `cardTypes`,
      `dimensions`, `usages`, `itemTypes`), and the `URLs` of a data license;
    - by other keys: the `signingKeyCertificates` of the roaming network operator by the `@id` of their signing key,
      then their `keyId`; `authenticationModes` by their `type`; the `transparencySoftwareStatus` of an energy meter by
      its `transparencySoftwareId`; the `accreditations` of a calibration laboratory by their `accreditationBody`, then
      their `number`, ordinally, as written; the `openSourceLicenses` of a release by their `@id` in upper case, their
      description, their URLs; `daysOfWeek` Monday first; `currentTypes` and `chargingModes` in the order of their
      definition;
    - as given: the `elements` of a tariff and their `priceComponents`, `images`, `relatedLocations`, `templateIds`,
      `locationLanguages`, the `hardwareRevisions` and `firmwareVersions` of a model, of a certificate and of the
      `energyMeters` of a certificate, these as well, regular openings and exceptional periods, `energySources`,
      `environmentalImpacts`, `marketLocationIds`, `meteringLocationIds`, `officialLanguages`, `treeHashAlgorithms`,
      the `urls` of a roaming network, certificate chains, and the arrays of custom data.
  - **Identifications** trimmed, as their type writes them: of charging station operators and grid operators in upper
    case with `*` (`DE*GEF`), of charging pools, stations, EVSEs, tariffs, groups and templates with their operator so,
    of e-mobility providers in upper case with the separator given, every other one as given. A charging tariff is
    identified as `ChargingTariff_Id`, `{operatorId}*T{suffix}` (`DE*GEF*T_AC`), as its templates and groups are (9.1,
    9.3), wherever it is named: its `@id`, `chargingTariffIds`, the `chargingTariffId` of a template and of the prices
    of a price statement (12.1); a reader refuses any other text there. Predefined values of
    signature methods, energy meter roles and legal status in their defined spelling (`OCMF`), NUTS codes in upper
    case, every other one trimmed; enumerations by their exact names.
  - **Without case:** where this specification compares identifications or other texts *without case*
    (*case-insensitively*), it compares them as `StringComparison.OrdinalIgnoreCase` of .NET does: code point by code
    point, a surrogate pair as one character, each mapped to its simple uppercase letter (the simple case mapping of
    Unicode, without a culture), one character to one. So `Ä` is `ä`, `ᾳ` is `ᾼ`, the micro sign `µ` (U+00B5) is the
    Greek `Μ`, and Deseret `𐐀` (U+10400) is `𐐨` (U+10428); but a character outside ASCII never becomes an ASCII one:
    `ı` is no `I`, `ſ` no `S`, the Kelvin sign `K` no `K`, and `ß` is neither `SS` nor `ẞ`, `ﬀ` no `FF`. Every other
    comparison is ordinal.
  - **Texts:** multi-language texts keyed by the lower-case code of a known language; a country by its ISO 3166-1
    alpha-3 code (`DEU`); URLs with their scheme (`https://` unless given); e-mail addresses as `a@example.com` or
    `Name <a@example.com>`; image types as registered (`image/png`); the shares of an energy mix as `42.5 %`, its
    environmental impacts as `350 g/kWh`; regular opening hours as `HH:mm`.
  - **Timestamps:** UTC to the millisecond, `yyyy-MM-ddTHH:mm:ss.fffZ`, the hour `00` to `23`: midnight is `00:00` of
    the day it begins, never `24:00` of the day before. The `startTime` and `endTime` of a restriction (`HH:mm`) are
    written alike.
  - **Numbers:** physical quantities as decimals in base units (V, A, W, Hz, VA, Wh, s), prices as decimals, each with
    the decimal places given, but zero as `0`; durations in seconds without trailing zeros (`60`, `60.5`); geographic
    coordinates as `lat`, `lng` and `alt`, without trailing zeros; numbers and booleans as JSON numbers and booleans,
    never as texts.
  - **Absent values** are left out, also empty arrays, texts and objects, except where empty means something: the
    `energySources` and `environmentalImpacts` of an energy mix (`[]`, unknown), the arrays of transparency software
    identifications of a certificate, the `name` of a charging station operator, `"24/7"` of opening times. An
    implementation MUST keep arrays as it read them.
  - **Unknown properties** are not held: an entity and a value hold only the properties their type defines.
  - **Custom data** (`customData`) is held as given, a JSON-LD context in it as well, numbers with their decimal
    places (`1.50`), and texts as texts, also those that look like timestamps, in every time zone; so is the custom
    data of an address.
- **Properties given by templates** are part of the content where they are given: an EVSE, charging
  station, charging pool, charging tariff, parking space or energy meter names its templates in
  `templateIds`, in an order that is content, and takes their properties at runtime only (the
  *effective* members, section 9.2). The content, the ETags of the network and of its entities, change
  sets and merges know them only in the template. A version whose templates make an effective member
  invalid, or whose offers overlap (section 9.4), is invalid.
- **The URLs of a roaming network** (`urls`): a roaming network MAY name where it is served, `~/RNs/{RN_Id}` at
  every server holding a copy of it, e.g. one of each holder of the keys of its operator (section 4.1): an array of at
  least one and at most 16 absolute `https` URLs of this roaming network, each once and of at most 512 characters,
  without user information, a query, a fragment or a trailing slash, the preferred one first; left out when it names
  none. Each is written as the trust anchor of the roaming network takes it (8.6): its host in ASCII, and an IPv4 address
  where its last label is a number, its port one from 1 to 65535, without white space, control characters or a `\`, its
  last segment the `@id` of the roaming network as written. Their order is content. They are a property
  of the roaming network, owned by its operator and changed as a whole, part of its ETags and so of what every commit
  signs: whoever verified one copy knows where the others are, and whoever reads the same head at several of them
  need not believe any one. A server serving a copy is not trusted for it, and naming a URL gives it no trust: what
  it serves is checked as everything read anywhere. They are for whoever reads the roaming network to follow; a
  server SHOULD NOT follow them by itself, and one that does MUST NOT follow redirects, nor ask hosts of its own or
  of private networks. The trust anchor of a roaming network (8.6) names them, unless it is given others.


## 3. ETags

An ETag is a digest of the content in one of three formats.

| Format | Digest over |
|---|---|
| `json` | the canonical JSON of the content (UTF-8) |
| `cbor` | the deterministic CBOR of the content |
| `effectiveTree` | the root of the hash tree along the entities of the effective content of a version (section 8) |

### 3.1 Representations

- **JSON:** `["json", "sha256", "hex", "<64 lowercase hex digits>"]`; the encoding MAY also be
  `base64`, with canonical padding, except in change sets (their `beforeETags`, `afterETags` and
  preconditions) and commits: these MUST write ETags in hex, and a reader MUST refuse others, as their
  signatures and identifications are calculated over them as written.
- **CBOR:** `[format, "sha256", h'<digest>']`, e.g. `["cbor", "sha256", h'291e…']`, the digest as a byte string.
- **Text:** `json:sha256:hex:<digest>`.
- **Algorithms:** `sha256` (default), `sha384`, `sha512`.
- A roaming network lists its ETags in `eTags`, ordered by format: `json`, then `cbor`, then its
  `effectiveTree` ETags in the order of its tree hash algorithms (section 8.3); their content is its own
  representation without them, with its `@context`.
- Every other entity MAY list its ETags in the `eTags` of a representation of its own: `json`, then `cbor`,
  `sha256`, over its content as its parent embeds it, without `@context` and without them (section 7), the
  HTTP `ETag` of POI_API and the one a precondition names. An embedded entity has none: the ETags of what
  embeds it cover it.
- `eTags` are written in `base64` unless asked otherwise; a reader takes both encodings.
- A reader MUST refuse a roaming network or another entity whose `eTags` are not the ETags of its content,
  and one with another `@context`. Both MAY be left out.

### 3.2 The CBOR ETag

The deterministic CBOR follows from the canonical JSON alone: a client that knows only the JSON
document can check both ETags. A number the model holds as a decimal without decimal places,
e.g. `maxPower` 22000 W, is the integer `22000` in CBOR as in JSON; `maxVoltage` 230.5 V is the
decimal fraction `4([-1, 2305])`.


## 4. Change sets

A change set leads from the version of its `beforeETags` to the version of its `afterETags`:

```json
{ "@id": "…", "roamingNetworkId": "rn1", "createdAt": "2026-10-12T12:00:00.000Z",
  "description": { "en": "…" }, "metadata": { },
  "changes": [ { "kind": "UpdateProperty", "entityType": "EVSE", "entityId": "DE*GEF*E1*1",
                 "propertyName": "maxPower", "oldValue": 22000, "newValue": 11000 } ],
  "preconditions": [ { "entityType": "ChargingPool", "entityId": "DE*GEF*P1", "eTag": [ "json", "sha256", "hex", "…" ] } ],
  "beforeETags": [ … ], "afterETags": [ … ], "signatures": [ … ] }
```

**Identification:** the `@id` of a change set is the SHA-256 of the canonical JSON (section 1) of the change set with
its `@context`, without `@id` and without its signatures, as 64 lowercase hexadecimal digits, in every epoch. A
change set identified otherwise MUST be refused, except the change set of a merge (5.3). So the same `@id` is the same
change set: one committed before is answered as committed (`alreadyCommitted`) and not committed again, nobody names
another change set with it, and signatures are added without changing it. A change set MUST have at least one change;
one without changes MUST be refused, except the change set of a merge.

**Rebased:** a change set prepared again for another version (rebased) keeps its changes, preconditions, description,
`createdAt` and metadata, has the ETags of the new version, and names the change set it was prepared from in its
metadata: `"rebasedFrom": [ { "@id", "beforeETags", "afterETags" } ]`, the earlier ones first, the one it was prepared
from last. A change set MUST be refused unless the `@id` of every entry is the one this change set has with the
`beforeETags` and `afterETags` of the entry and with the entries before it as its `rebasedFrom` (before the first one
none: without `rebasedFrom`), and `rebasedFrom`, when there, has an entry. A change set named so counts as committed with the rebased one: it is answered
as committed, waits no longer (4.2) and is not committed again. Only its old values tell that a change set committed
meanwhile changed what a change set changes: one with a change, but an `Add` or `AddElement`, without `oldValue` is not
rebased, and a change set naming `rebasedFrom` with such a change MUST be refused.

**Preconditions** (optional, written only when there are any, signed with the change set): the ETag an
entity MUST still have for the change set to apply, or to be rebased onto another version. The ETag of an
entity is the one of its representation as the roaming network embeds it, with everything it embeds: over
its canonical JSON (section 1), or the canonical CBOR of its keys and values, with the hash algorithm the
ETag names; the HTTP `ETag` an entity is served with as it is given (POI_API: `?view=stored` for what it
serves as it is at runtime by default, with the properties its templates give it, section 9.2, telling
this ETag as `X-Stored-ETag` as well). The entity
is found by its type and identification, compared as the type compares it. A precondition names a `json` or
a `cbor` ETag: a reader MUST refuse one naming an `effectiveTree` ETag, as an entity has none (8.3)
(`A precondition names no effectiveTree ETag: an entity has none!`), and with it the change set
(`Invalid precondition <index>!`). A change set whose preconditions
do not all hold in the version it is applied to MUST be refused; a rebased change set keeps them. They hold
in a merge as well (section 5.3): a change set committed for a version older than a tip it will be merged
with MUST be refused where that tip changed or removed an entity it names since their common ancestor.

**Kinds:** `Add` and `Remove` of an entity; `UpdateProperty` and `RemoveProperty` of a property of an entity;
and the element changes `AddElement`, `RemoveElement`, `ReplaceElement`, `UpdateElementProperty` and
`RemoveElementProperty` of one element of a property, named by `elementPath`, an array of
`{ "propertyName", "elementId"? }`:

- the first segment names a property of the entity, every further one a property of the value the segment before
  names. A segment on an array MUST name an element by `elementId`: the `@id` text of an object, a text itself,
  compared as the identification type of the property compares them, any other ordinally: `EVSEIds`, `chargingStationIds`, `chargingPoolIds`, `chargingTariffIds`, `energyMeterIds`, `parkingSpaceIds`, `parkingSensorIds`, `parkingProductIds`, `eMobilityProviderIds`, `chargingStationOperatorIds`, `EVSEGroupIds`, `chargingStationGroupIds`, `chargingPoolGroupIds` and `templateIds` hold identifications of their entity types, `brands`, `chargingConnectors` and `energyMeters` objects with identifications of theirs, `signatureMethods` signature methods (without case);
  every element of the array MUST have one and no two the same, else the change is refused.
  A segment on any other value MAY name its `@id`, which it then MUST have;
- `AddElement` names an element that does not exist yet, or an absent property, and its `newValue` MUST have the
  `elementId` of the segment; it goes where the ordinal order of the identifications puts it, when the array is in
  that order, otherwise at its end; to `templateIds`, whose order is content, always at its end. `ReplaceElement`
  keeps the identification. `UpdateElementProperty` and
  `RemoveElementProperty` change `propertyName` of the object named, never `@id`. An array left empty is removed;
- an element change MUST be checked as the `UpdateProperty`, or `RemoveProperty` when nothing is left, of the
  property its first segment names: owners (section 4.1), changeable properties, the result. The `signingKeys` and
  `identityKeys` of a party and the `treeHashAlgorithms` (section 8.3) and `urls` (section 2) of a roaming network
  are not changed element by element;
- its `oldValue` is the element, or the property of the element, it names (JSON `null`: absent); `AddElement` has
  none.

**Old values:** a change whose `oldValue` is not the value it finds MUST be refused. Both are compared as their
canonical JSON (section 1): the number `22000` read from a text is the decimal 22000 without decimal places a
reader holds, and `22000.0` is another value. A change without `oldValue` compares nothing: the `beforeETags` pin the
version it applies to, and a merge (5.3) compares versions, not old values; but it can not be rebased (above). One
preparing a change set therefore gives every change but an `Add` and an `AddElement` the `oldValue` it finds (JSON `null`
for none).

**New values:** what a change set gives is what the content holds. A change writes its new value into the entity,
which is read again, and the content holds what the entity then writes (section 2, "Written forms"): a change whose
`newValue` is written otherwise MUST be refused, compared as canonical JSON - of an `UpdateProperty` the property, of
an `Add` the entity without its `lastChange` (and without its `created`, unless given), of an `AddElement` or
`ReplaceElement` the element, of an `UpdateElementProperty` the property of the element. A new value the content does
not hold at all, e.g. an empty array it leaves out, MUST be refused as well: it is a removal. So the owners sign what
the content holds, and an implementation applying change sets to JSON takes their values as they are; one preparing a
change set, or a merge (5.3), writes them so before they are signed.

**Timestamps:** a change set sets `lastChange` to its **stamp**: its `createdAt`, or the `lastChange` of the roaming
network of the version it is applied to, where that is later, so that no `lastChange` goes back, whatever time its
signer chose; its keys are still checked at its `createdAt` (4.1). It sets it of the roaming network always; of an entity
when it is added (and `created`, unless given) or when one of its own properties changes; and of every entity
embedding one it adds, changes or removes, up to the roaming network: the charging station, charging pool and
charging station operator of an EVSE, the charging pool and operator of a charging station, the operator of a
charging pool, the owner of a charging tariff, template, group or offer, the grid operator of a grid connection
point, the parking operator of a parking garage, space, space template, sensor, space group or product, the
manufacturer of a model or transparency software release, the conformity assessment body of a certificate.
`lastChange` therefore tells when the representation of an entity, with everything it embeds, last changed, as
its ETag does; the history tells what changed. Grid connection points, brands (embedded in operators, pools,
stations, EVSEs and RFID authentication modes), parking products, models, transparency software releases and
certificates have no timestamps; energy meters, values of what embeds them, keep those of their new value.

**What is signed** is named by a versioned JSON-LD context, `https://open.charging.cloud/contexts/wwcp/roamingNetwork/<object>/v<n>`:
it tells what an object is and in which version, and every signature input and every identification
contains it as `@context`, also where the object is embedded and its JSON leaves `@context` out. A new
version of an object, or of how its signature input is made, is a new context. A verifier compares it as
text, never fetches it, and MUST refuse a context it does not know. Signature values are canonical
standard Base64; there is no `profile` and no `encoding`. Every other object has a context of the same
form, the roaming network (`https://open.charging.cloud/contexts/wwcp/roamingNetwork/v1`) and the
entities and values it holds (for example `…/roamingNetwork/evse/v1`) included; embedded, they leave it
out, so of these only the context of the roaming network is part of its content (section 2).

**Signatures** of the owners of what it changes (section 4.1): `{ algorithm, keyId, value }`. The
signature input is the canonical JSON of

```json
{ "@context": "https://open.charging.cloud/contexts/wwcp/roamingNetwork/changeSet/v3", "algorithm": "…", "keyId": "…",
  "changeSet": <the change set without its signatures> }
```

Algorithms are the COSE names of Styx: `Ed25519`, `Ed448`, `EdDSA`, `ES256`, `ES384`, `ES512`,
`ES256K`, `ESP256`, `ESP384`, `ESP512`, `ESB256`, `ESB320`, `ESB384`, `ESB512`, `ML-DSA-44`,
`ML-DSA-65`, `ML-DSA-87`, `ML-DSA-44-Ed25519`, `PS256`, `PS384`, `PS512`, `RS256`, `RS384` and
`RS512`. ECDSA is signed deterministically (RFC 6979). A verifier MUST refuse non-canonical Base64, an
algorithm name that is not canonical, and a key identification other than the one of the trusted key.

- **RSA** (`PS256`, `PS384`, `PS512`: RSASSA-PSS; `RS256`, `RS384`, `RS512`: RSASSA-PKCS1-v1_5; with SHA-256,
  SHA-384 or SHA-512 [RFC 8017, RFC 8230]): the key is a COSE key of key type `RSA` (3) with `n` and `e`, its modulus
  at least 2048 bits wide [RFC 8230, Section 6.1]; a verifier MUST refuse a signature of a smaller key. RSASSA-PSS
  uses MGF1 with the hash of the algorithm and a salt as long as that hash, 32, 48 or 64 bytes [RFC 8230, Section
  2]; a verifier MUST refuse another salt length and MUST take any salt of that length. A PSS signature, unlike
  one of ECDSA after RFC 6979, is not determined by key and input: whoever signs MAY draw the salt at random, so
  the same input signed twice need not give the same value, and a verifier MUST NOT expect it to. Where POI3 signs
  deterministically, as commits, checkpoints and change sets by default, it takes a salt of zero bytes, so that its
  own signatures are reproducible; that is its choice, not a rule.
- **ML-DSA-44-Ed25519** (COSE -58, as requested by draft-ietf-jose-pq-composite-sigs-07 and not registered by IANA
  yet; the name may change with the registration): the composite `MLDSA44-Ed25519-SHA512` of RFC 10073. The key is
  a COSE key of key type `AKP` (7) whose `pub` is the ML-DSA-44 public key (1312 bytes) followed by the Ed25519
  public key (32 bytes). The signature is the ML-DSA-44 signature (2420 bytes) followed by the Ed25519 signature
  (64 bytes). Both sign the message representative `M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)` of RFC
  10073, Section 2.2, with `Prefix` the 32 bytes of `CompositeAlgorithmSignatures2025`, `Label`
  `COMPSIG-MLDSA44-Ed25519-SHA512`, the context `ctx` empty (`len(ctx)` the byte 0) and `M` the signature input;
  ML-DSA-44 signs it with `Label` as its context. A verifier MUST take the signature only where both components
  verify, and MUST refuse a key or signature of another length.

### 4.1 Keys and owners

A **key** of a party is a public COSE key in its static data:

```json
{ "@id": "<SHA-256 COSE key thumbprint [RFC 9679], 64 lowercase hex digits>",
  "key": "<Base64 of the deterministic CBOR of the public COSE key>",
  "notBefore": "…", "notAfter": "…", "holder": "…", "usages": [ "…" ] }
```

`holder`, optional, names who holds the private key, e.g. one of several companies holding the keys of the RNO
together; it is no part of the thumbprint. A key keeps its holder: a version that names a key of a party with
another `holder` than the version it follows, or with one where that named none or none where that named one,
MUST be refused. A holder handing a key over to another gives that one a new key instead.

`usages`, optional, names what a **signing key** may sign; a signing key naming none signs everything its party
owns. So a charging station operator signs its pools with one key and its tariffs with another. The usages are
written in their ordinal order, each once, and are no part of the thumbprint; a reader MUST refuse an unknown one,
and an identity key naming any:

| Usage | What a signing key naming it signs |
|---|---|
| `infrastructure` | charging pools, stations, EVSEs, their templates and groups, energy meter templates and groups, grid connection points, parking garages, spaces, sensors, products and their templates and groups |
| `tariffs` | charging tariffs, their templates and groups, charging tariff offers |
| `priceStatements` | price statements (section 12), session price assignments (14.4) and customer consent receipt countersignatures (14.9) |
| `statusStatements` | operational status statements (section 12.6) |
| `chargeTransparencyRecords` | the charge transparency records of a charging station operator, e.g. the signed documents of its charging sessions: signed outside the history, a verifier takes the key from a verified proof of the station (14.3) |
| `witnessPublications` | the receipts of an independent witness that it retrieved a price publicly, signed outside the history: a verifier takes the key from a witness publication policy it accepted (14.6) |
| `models` | the models of a charging station or energy meter manufacturer |
| `software` | the transparency software releases of a transparency software manufacturer |
| `certificates` | the certificates of a conformity assessment body, of charging station and energy meter models |
| `calibrationCertificates` | the calibration certificates of a calibration laboratory, as JSON-LD (`digitalCalibrationCertificate/v1`) and as XML of the PTB (`ptbCalibrationCertificate`): signed outside the history, a verifier takes the key from the roaming network or from a verified proof of the station (14.10) |
| `payments` | the `evTaler` merchant of a charging station operator and the `webPaymentURL` of an operator, a charging pool, a station and their templates: whoever changes them redirects the payments of its stations; and its settlement statements of EV Taler sessions, which are no content ([concepts/EVTaler.md](concepts/EVTaler.md), 5.4) |
| `party` | everything else the party owns: its own properties but `evTaler` and `webPaymentURL`, its `signingKeys` by a signing key; of the RNO also the roaming network, adding and removing parties, commits and attestations (8.5) |

A signing key of a calibration laboratory naming usages names only `party` and `calibrationCertificates`, and no
key of another party names `calibrationCertificates`; a reader MUST refuse a key naming otherwise, as the party is
read. The key signing calibration certificates is typically held by a test bench or an HSM of the laboratory, apart
from the one changing its data, as `chargeTransparencyRecords` and `witnessPublications` are apart for an operator.

A change is signed by a signing key of its owner that may sign the usage of the entity it changes, whoever owns
it; a change of the `evTaler` of a charging station operator, an element change within it as well, and of the
`webPaymentURL` of an operator, a pool, a station or their templates the usage `payments`. Adding a pool, a station or
their templates with a `webPaymentURL`, a pool by one of its stations as well, needs a key that may sign both
`infrastructure` and `payments`. A signing key of the RNO also signs it when it may sign `party`, the usage of
everything the RNO owns: so the RNO
signs in place of a party without signing keys, e.g. the certificates of a body or the grid connection points of a grid
operator not taking part, with the keys it signs everything else with.

A reader MUST calculate the thumbprint and refuse a key whose `@id` differs, and a key with
private parts. The roaming network operator (RNO) and every other party - charging station operators,
e-mobility providers, grid operators, parking operators, charging station and energy meter manufacturers,
transparency software manufacturers, conformity assessment bodies and calibration laboratories - each name 1..n
`signingKeys`, e.g. secp256r1, and 1..n `identityKeys`, e.g. secp521r1; a key is not both. A grid operator or a
conformity assessment body not taking part names neither; a calibration laboratory always names both, as nobody
signs its calibration certificates in its place. The RNO names no `signingKeys` of its own: its signing keys are those its
`signingKeyCertificates` certify (8.6), and a reader MUST refuse an RNO naming `signingKeys`, also the reader of a proof. The RNO is the `operator` the roaming network embeds, the party
`{"entityType": "RoamingNetworkOperator", "entityId": its @id}`; the roaming network names no keys
of its own, and a reader MUST refuse one that does. The `keyId` of a
signature is the `@id` of the key.

Every change has exactly one **owner**:

| Change | Owner |
|---|---|
| the RNO itself, the roaming network itself | the RNO |
| `Add` and `Remove` of a charging station operator, e-mobility provider, grid operator, parking operator, charging station manufacturer, energy meter manufacturer, transparency software manufacturer, conformity assessment body or calibration laboratory | the RNO |
| the other properties of such a party | the party; the RNO for a party without signing keys |
| pools, stations, EVSEs and tariffs | the charging station operator their identification names |
| templates, groups and charging tariff offers | the party embedding them (the parent of an `Add`): a charging station operator, an e-mobility provider (its groups and offers), a grid operator (its energy meter templates and groups) or a parking operator (its parking space templates and groups) |
| brands | the owner of what embeds them: the charging station operator |
| parking garages, spaces, sensors and products | their parking operator (the parent of an `Add`) |
| charging station and energy meter models | their manufacturer, the parent of every change of them: a model is unique within its manufacturer only |
| transparency software releases | their transparency software manufacturer (the parent of an `Add`) |
| certificates (`ConformityCertificate`) | the conformity assessment body that issued them (the parent of an `Add`); the RNO for a body without signing keys |
| `notifiedBodyNumber` and `notifiedFor` of a conformity assessment body | the RNO, which vets the body: no body declares itself notified |
| `accreditations` of a calibration laboratory | the RNO, which vets the laboratory: no laboratory declares itself accredited |
| a grid connection point | its maintainer: the party its `maintainedBy` names, else its grid operator; an `Add` also its grid operator |
| `maintainedBy` of a grid connection point | its grid operator, its maintainer, or an identity key of the RNO |

A grid operator signs its templates and groups, and "its grid operator" signs, with its signing key,
or the RNO in its place while it has none. A
grid connection point's `maintainedBy` names a charging station operator or parking operator of
the network; its identification is unique within the network.

**Who states a certificate:** a certificate the RNO adds or changes in place of a conformity assessment
body without signing keys says so, `"statedBy": "roamingNetworkOperator"`; one the body signs itself
names no `statedBy`. A change set adding or changing a certificate whose `statedBy` does not say who
signs it, as the version before has the keys of the body, MUST be refused: a body that got its keys
since changes a certificate the RNO stated only by removing its `statedBy`, stating it itself. So a
reader of a proof tells the statements of a body from those of the RNO, also once the body has keys.

**What a certificate rests on:** a body issues a certificate under a legislation only while the RNO says it is notified
for it; a change set in which the body issues one under a legislation the same change set adds to its `notifiedFor`
needs the signatures of both. A `notifiedBodyNumber` names one body: a version MUST NOT hold two bodies with the same
number. The `version` of a transparency software release is the one it was added with: a new version is a new release,
and a change set changing it, also by removing the release and adding it again, MUST be refused, so that a certificate
naming a release names the version that was assessed.

**Calibration laboratories** (`CalibrationLaboratory`, context
`https://open.charging.cloud/contexts/wwcp/roamingNetwork/calibrationLaboratory/v1`, child array
`calibrationLaboratories`) issue the calibration certificates of single charging stations and energy meters
(14.10). A laboratory is a party of its own, not a conformity assessment body: an accredited laboratory is no notified
body, and a body is no laboratory unless it is both, in which case it is a party of each kind, of the same `@id` if
it likes, told apart by their kind (`entityType`, `conformityAssessmentBodyId`, `calibrationLaboratoryId`). The `@id`
of a laboratory is trimmed, as given, and compared without case (section 2). A laboratory has the properties of a
body but `notifiedBodyNumber`, `notifiedFor` and its `certificates`: `name`, `description`, `dataSource`,
`dataLicenses`, `address`, `logos`, `geoLocation`, `telephone`, `email`, `homepage`, `hotline`, `termsAndConditions`,
`signingKeys`, `identityKeys`, `created`, `lastChange`, `customData`; and its `accreditations`. It embeds no child arrays. No content names a laboratory, only the
certificates it signs outside the history do, so removing one is never refused for being named.

**What an accreditation says:** each of the `accreditations` of a laboratory is

```json
{ "accreditationBody": "DAkkS", "number": "D-K-15071-01-00", "standard": "ISO/IEC 17025:2017",
  "itemTypes": [ "ChargingStation", "EnergyMeter" ],
  "scope": { "de": "…", "en": "…" }, "scopeURL": "https://…",
  "validFrom": "2024-03-01T00:00:00.000Z", "validUntil": "2029-02-28T23:59:59.999Z" }
```

`accreditationBody`, the national accreditation body (`DAkkS`, `UKAS`, `COFRAC`), and `number`, its accreditation
number, are trimmed texts, as given; `standard` is one of the predefined values, so far only `ISO/IEC 17025:2017`;
`itemTypes`, at least one of `ChargingStation` and `EnergyMeter`, says which equipment it covers, the part of its scope
a verifier checks; `validFrom` is before `validUntil`; `scope`, a multi-language text, and `scopeURL`, the annex of the
accreditation, are optional and describe it to people. A pair of `accreditationBody` and `number` names one
accreditation: a version MUST NOT hold it twice, in one laboratory or in two, both compared without case (section 2). A
laboratory without accreditations is a laboratory; its certificates count only where a verifier does not require an
accredited calibration (14.10). The RNO changes the accreditations, the laboratory everything else it owns.

**How releases and certificates are identified:** the `@id` of a transparency software release is the `@id` of its
manufacturer, a colon and a name of its own without one, e.g. `OpenChargingCloud:chargy-2.0`; the `@id` of a
certificate is the `@id` of the body issuing it, a colon and a name without one, e.g. `PTB:2026-0042`, its number as a
document being its `documentNumber`. The prefix is compared without case, as these identifications are. A version or
change set holding a release or a certificate identified otherwise MUST be refused. So no manufacturer takes the
identification of another one's release, which energy meters, stations and certificates name alone, no body that of
another one's certificate, and two bodies numbering their certificates alike both have them.

**Within a change set**, a change is owned as applying it decides, after the changes before it: what an earlier
change of the change set added is owned by the parent of that `Add`, a grid connection point an earlier change handed
on by its new maintainer; what an earlier change removed, alone or with the party embedding it, by nobody, and a change
of it MUST be refused, until an `Add` adds it anew. A change of a group is
one of a group of an e-mobility provider while a provider has it, after the changes before it, else one of the group of
the charging station operator its identification names (9.3): once removed from its provider, the identification of a
provider's group names the group of the operator of the same prefix (`DE-XYZ` and `DE*XYZ`), which that operator owns,
not the provider.

A change set MUST be refused unless, for every owner of one of its changes, it has a valid
signature with a key that owner names **in the version the change set is applied to**, valid at
its `createdAt`: a signing key for data, one that may sign its usage; for the `signingKeys` of a party, the
`signingKeyCertificates` of the RNO, one of its signing keys that may sign for the `party`, or one of its identity
keys; for its `identityKeys` one of its identity keys. For recovery, an
identity key of the RNO also counts for both kinds of keys of every other party. Every signature
MUST be by a key of a party, or by a new identity key of one of its changes (proof of possession, below). A party is added with at least one key of each kind, a grid operator
or a conformity assessment body also with none, and without embedded children, and keeps at least one of each once it has them. The RNO decides who is a member: removing a
party removes everything it embeds, and needs no signature of the party. The RNO itself is
neither added nor removed: a change set that does MUST be refused. A roaming network without an
RNO can not be changed where only the RNO may.

**What another party names** is not withdrawn while it names it: a version MUST NOT name a party, a model, a hardware
revision or a firmware version of a model, a transparency software release, a certificate, a grid connection point, a
charging station or a parking space it does not hold, so a change set removing one of them, or a party embedding it,
while another party still names it MUST be refused, also one of the RNO. The party naming it changes its data first, or
both change it in one change set, which then needs the signatures of both: so the RNO removes a party another one still
names only together with that party. A reader SHOULD say so when it refuses a change set for it.

**What a model rates** limits what names it: a version MUST NOT hold a charging station whose `maxPower`, or that of
one of its EVSEs, is above the `maxPower` of the model it names, nor an energy meter signing with a signature method its
model does not name, where the model names any; each as it is at runtime, with what its templates give it. So a change
set raising one of them above its model, or a manufacturer's lowering its model below one of them, MUST be refused; the
manufacturer changes the model together with the party naming it, as above. The other data of a model describe it, a
station or a meter may differ from them: e.g. its `currentTypes`, `connectorTypes` and `numberOfEVSEs`, its
`maxCurrent`, `accuracyClass` and `measurands`.

**When a server takes a change set**, to commit it or to let it wait (4.2), every key it counts MUST also be valid
when the server takes it, by its clock, and its `createdAt` MUST NOT be later than then, a few minutes of clock skew
aside: a `createdAt` chosen before lets no key sign once it expired. Made for another version than the head, it MUST
also not conflict with a tip it will be merged with as section 5.3 says: signed by a key that tip removed, or which
expired there; it is prepared again for the head. Its commit MUST merge with the head, and the version it was made
for MUST NOT be too old (5.3, "No conflict from a change set"). A server taking the commit of a peer checks what the
commit says, not the clock of the server that took it, nor how old the version is it follows.

Nobody can replace the identity keys of the RNO once they are lost or expired. An RNO SHOULD name
at least two identity keys with different `notAfter`, and SHOULD replace an identity key before it
expires; with a quorum, each holder SHOULD, e.g. a next identity key whose `notBefore` and `notAfter`
overlap those of its current one.

**Quorum.** So that no single company decides for the network, several holders MAY share the keys of the
RNO: each names its keys with its `holder`, and the RNO names its `minConsensus`, e.g. 2 of 3 holders, written
unless 1. Where the RNO must sign, signatures with keys of `minConsensus` different holders are needed, keys
naming no holder having one holder together: for the data it owns signing keys, for its keys, its
`minConsensus` and the recovery of other parties identity keys, of the kinds the rules above allow for one
signature. A holder MAY name several keys of a kind, e.g. identity keys of different `notBefore` and
`notAfter`: holders are counted, not keys, in `minConsensus` and wherever signatures are counted, so a holder
signing with all its keys, or renewing one, still has one voice; a signing key counts only where it may sign the
usage. `minConsensus` MUST be
more than half of the holders of each kind of keys of the RNO and at most as many, so that two quorums
always share a holder: two contradicting decisions need a holder signing both, and that holder can be named;
an odd number of holders is not needed, e.g. 3 of 4. A version that breaks this rule MUST be refused. The
quorum of the version a change set is applied to counts, as its keys do. The key statement of an RNO with a
quorum is signed by as many holders (8.6), and a verifier needs attestations of as many (8.5).

**Holders joining and leaving.** Who holds the keys of the RNO, and how many of the holders decide, changes as
everything it owns: by a change set of its `identityKeys`, its `keyStatement`, its `signingKeyCertificates` and,
where the quorum changes, its `minConsensus`, signed by identity keys of `minConsensus` holders of the version it is
applied to, and by every identity key it enters anew (see above). So a roaming network MAY begin with one holder,
a second one joining it, both deciding from then on, a third one after, two of three deciding; and a holder leaves
the same way, by the quorum before, which need not include it. The rule above holds for every version, not between
the changes of one change set: a change set MUST be refused when the version it leads to breaks it, and MUST NOT be
refused for the keys and the `minConsensus` of the RNO as they are between two of its changes, e.g. two holders
with a `minConsensus` of 1 before the change of the `minConsensus` follows. Otherwise no change set led from one
holder to two, or back.

**Own signing keys.** Each holder certifies its own signing keys with one of its identity keys (8.6). A change of
the `signingKeyCertificates` of the RNO that adds and removes only certificates of one holder, compared with the
version it is applied to, is also signed by one identity key of that holder alone: so a holder renews its signing
keys without the others. A change touching the certificates of another holder, or naming another holder, needs the
quorum as above. The RNO keeps at least one certificate; a change of its identity keys certifies its signing keys
anew in the same change set where the old identity keys certified them.

This holds for every change the RNO owns (see the table above), above all for who is a member: adding or
removing a charging station operator, an e-mobility provider, a grid operator or a parking operator, and
replacing their keys for recovery, MUST be signed by `minConsensus` holders, never by one alone. However the
signing keys of a holder come to be trusted, by the certificate of its own identity key (8.6) or otherwise, such
a key gives its holder one voice only; no way of trusting keys may let fewer holders than `minConsensus` decide
what the RNO owns.

**Proof of possession.** Every identity key a change enters anew MUST sign its change set as well: those of a party
it adds, and those of new `identityKeys` of a party, also of the RNO, that the party does not name in the version
the change set is applied to; also one whose `notBefore` is still to come. So no party is added without asking for
it, and none gets an identity key it does not hold, e.g. one of another party, by mistake or on purpose. Such a
signature proves the possession of the key only: it is no signature of an owner, and the key counts for its party
once the change set is committed. A party asking to be added therefore makes the change set adding it, signs it
with each of its identity keys and hands it to the RNO, whose holders sign it as their quorum needs (4.2). Its
signing keys come with its identity keys: they need no signature of their own. A grid operator added without keys
gives none.

### 4.2 Co-signing

The holders of a quorum, and the owners of the changes of one change set, sign it each on its own, in any order:
signatures sign the change set without the others (4), so adding one changes nothing it says. A server MAY offer a
place where a change set **waits** for the signatures still missing, `~/history/changeSets/pending`:

- It takes a change set to wait only when it fits a version not too old (5.3), every signature it has is valid by a key of that
  version valid at its `createdAt` and when it takes it, or by a new identity key of one of its changes (4.1), at least one is by an owner
  of one of its changes (4.1), and its changes apply
  to that version, leading to its after ETags. So nobody makes it hold change sets nobody owning anything signed.
- More signatures come with the change set again, or by themselves for its `@id`, which names its content (4), so no
  other change set takes its place. Signatures by the same holder count once, as in 4.1.
- Once its owners signed it, by as many holders as their quorums need, the server commits it as it commits any
  change set, and it waits no longer. Also when it is committed otherwise, e.g. as a peer sends its commit.
- It waits until then, unless withdrawn, or once it fits no version any longer, e.g. after a compaction, or its
  commit is refused: then it can never be committed; or once it waited longer than the server lets a change set wait,
  counted from when it came there (30 days by default). A server MAY limit how many wait, and SHOULD limit how many of
  one party wait, counted for the party of the first signature of each one (50 by default), so that no party takes
  the places of the others, those of the RNO among them.
- A **withdrawal** is signed by a key of an owner of one of its changes, of the kind that owner signs it with,
  valid when it is withdrawn and when the server takes it, as the keys of a change set:

  ```json
  { "@context": "https://open.charging.cloud/contexts/wwcp/roamingNetwork/changeSetWithdrawal/v1",
    "roamingNetworkId": "rn1", "changeSetId": "…", "withdrawnAt": "2026-10-22T12:05:00.000Z",
    "algorithm": "ES256", "keyId": "<@id>", "value": "<Base64>" }
  ```

  Its signature signs the canonical JSON of `@context`, `algorithm`, `keyId`, `roamingNetworkId`,
  `changeSetId` and `withdrawnAt`, the timestamp written as here.
- Withdrawn, a change set MUST be refused again, waiting or committed at once, also as a change set rebased from it,
  until the version it was made for is too old for a change set anyway (5.3): submitted again, it needs new signatures,
  as a change set of its own. So a withdrawal holds, and what a server remembers of it bounds itself.
- The server keeps the change sets waiting in its store, `{type: "pendingChangeSet", changeSet, since}` with the
  signatures it has and since when it waits, `{type: "pendingChangeSetDropped", changeSetId}` and
  `{type: "pendingChangeSetWithdrawn", changeSetId, commitId, withdrawal?}` with the commit of the version it was made
  for and the signed withdrawal, so that they still wait, and stay withdrawn, after a restart.
- **Across servers:** peers MAY synchronize the change sets waiting, their newly added signatures and their withdrawals
  over the WebSocket of the history (`pendingChangeSets`, `coSignChangeSet`, `addPendingSignatures`, `withdrawChangeSet`
  and the topic `pendingChangeSets`), so that each holder signs at its own server and no single server has to stay
  reachable for a quorum to decide. Every peer checks each change set and withdrawal against its own history under its
  own limits (`MaxPendingChangeSets`, `MaxPendingChangeSetsPerParty`, `PendingChangeSetExpiry`), keeps the signed
  `withdrawal` while the version it was made for is not too old, and pushes neither signatures nor withdrawals back to
  the server they came from; reconnecting peers apply the `withdrawals` before pushing what waits at them, so an offline
  peer does not revive a withdrawn change set.

POI_API answers `{status, changeSet?, withdrawal?, missing?, commitId?, description?}`, `status` one of `pending`,
`committed`, `alreadyCommitted`, `withdrawn`, `refused` and `notFound`, `missing` one text per change whose owners
have not signed it yet, `withdrawal` the signed withdrawal when `status` is `withdrawn`:

| Request | |
|---|---|
| `GET ~/history/changeSets/pending` | the change sets waiting and active withdrawals, `{pendingChangeSets: [ … ], withdrawals?: [ … ]}` |
| `POST ~/history/changeSets/pending` | a change set to wait, or to be committed: 202 Accepted while it waits, 201 Created once committed |
| `GET ~/history/changeSets/pending/{changeSetId}` | one of them |
| `POST ~/history/changeSets/pending/{changeSetId}/signatures` | `{signatures: [ … ]}` of it |
| `DELETE ~/history/changeSets/pending/{changeSetId}` | its withdrawal |

and over the WebSocket of the history `pendingChangeSets`, `pendingChangeSet {changeSetId}`, `coSignChangeSet
{changeSet}`, `addPendingSignatures {changeSetId, signatures}` and `withdrawChangeSet {withdrawal}`, with the topic
`pendingChangeSets` of every change set that starts or keeps waiting, or waits no longer. Who may submit is the
server's to decide, as for `COMMIT ~/history/changeSets`.

**Pending key statements.** Because the `keyStatement` of the RNO is part of its content (8.6), a change set admitting
or dismissing a holder or replacing identity keys of the RNO (4.1) hashes the completed `keyStatement` in its
`afterETags`, and therefore needs `keyStatement` signed by its required identity keys before the change set itself is
made. A server MAY offer `~/history/keyStatements/pending` where candidate key statements of the RNO wait for those
signatures, identified by `statementId`, the 64-character lowercase hexadecimal SHA-256 of their canonical content
without `signatures` (8.6):

- It takes a key statement only when the RNO of the head names identity keys, the statement names this roaming network
  and this operator, satisfies the quorum rule (`minConsensus` more than half of its holders and at most as many, 4.1),
  preserves the `holder` of every identity key it shares with the RNO of the head (4.1), is valid when it is signed and
  when the server takes it (within clock skew) and, where the head already states a `keyStatement`, follows it in time
  (`signedAt` of the head's ≤ its `signedAt` ≤ `validUntil` of the head's, 8.6), every signature it carries is valid by
  an identity key of the head's RNO or of the statement itself valid at its `signedAt`, and at least one signature is by
  an identity key of the head's RNO valid when the server takes it. So no party outside the current RNO makes a server
  hold proposals.
- Signatures submitted for the same `statementId` are merged and ordered by `keyId`, so every server arrives at the
  identical `keyStatement` representation, and so at the same `afterETags`, regardless of the order in which signatures
  arrive.
- Its `status` is `pending` while signatures of either the quorum of the head (`head.minConsensus` holders of the head's
  identity keys) or the statement's own quorum (`statement.minConsensus` holders of `statement.identityKeys`) are still
  missing, and `ready` once both quorums signed it; a `ready` statement stays available so any holder's server can make
  or co-sign the change set embedding it until a commit states it on the head (`committed` / `alreadyCommitted`), a new
  head makes it unable to follow, or its `validUntil` or the server's waiting limit passes. A server SHOULD bound how
  many wait at once (32 by default) and keeps them in its store as `{type: "pendingKeyStatement", keyStatement, since}`
  and `{type: "pendingKeyStatementDropped", statementId}`.
- POI_API serves `GET ~/history/keyStatements/pending` (`{pendingKeyStatements: [ … ]}`), `POST
  ~/history/keyStatements/pending` (202 Accepted while `pending`, 200 OK once `ready` or `alreadyCommitted`), and `GET
  ~/history/keyStatements/pending/{statementId}`, answering `{status, statementId?, keyStatement?, missing?, commitId?,
  description?}`, and over the WebSocket `pendingKeyStatements`, `pendingKeyStatement {statementId}`,
  `proposeKeyStatement {keyStatement}` and the topic `pendingKeyStatements` (action `pendingKeyStatement`), which peers
  synchronize alongside `pendingChangeSets`.


## 5. Commits

A commit is one step of the history: a change set applied to the version of its first parent.
Every server may commit; there is no leader. The history is a graph: a commit has no parents
(genesis), one, or two (merge).

### 5.1 Identification

The commit identification is the digest, with the identification hash of its epoch (11.1), SHA-256 in the
first one, of the canonical JSON of

```json
{ "@context": "https://open.charging.cloud/contexts/wwcp/roamingNetwork/commit/v3", "roamingNetworkId": "rn1", "revision": 1,
  "eTags": [ <the ETags of the resulting version> ],
  "parentIds": [ "<first parent commit id>", "<second one, for a merge>" ],
  "changeSet": <the change set without its signatures> }
```

as 64, 96 or 128 lowercase hexadecimal digits. A genesis commit has neither `parentIds` nor `changeSet`.
From the second epoch on, the content names `"epoch"`, and the genesis of an epoch its `"profiles"` (11.3).
In the first epoch it names neither, and a commit naming `"epoch": 1` is refused, so that a commit has one
identification; checkpoints name their epoch in every one (10.1).
The `eTags` include the `effectiveTree` ETags of the version (section 8.3).
The `revision` is one more than the highest revision of the parents, 0 for a genesis commit.
Signatures are not part of it: neither those of the change set nor those of the commit, so that
they can be added later without changing the identification.

### 5.2 Representation

```json
{ "@id": "<commit id>", "roamingNetworkId": "rn1", "revision": 1, "eTags": [ … ],
  "parentIds": [ "…" ], "changeSet": <the change set with its signatures>,
  "signatures": [ <commit signatures> ] }
```

A reader MUST calculate the identification and refuse the commit when it differs from `@id`.
The CBOR representation has the keys and values of the JSON one.

A commit with one parent MUST be refused unless its change set is identified by its content and has changes
(section 4), fits the version of its parent, is signed by its owners (section 4.1) and leads to its ETags.

### 5.3 Merges

The **tips** of a history are the commits no other commit follows, in their **order**: the higher
revision first, among equal revisions the lower identification (ordinal). A server merges the
first two tips that do not conflict, again and again. Their **merge commit**:

- `parentIds`: the two tips in their order; its change set leads from the version of the first one;
- the change set has the `@id` `merge-` followed by the first 32 hex digits of the SHA-256 of
  `"<first parent id>+<second parent id>"` (UTF-8), identified by its parents, not by its content (section 4), which
  only the change set of a merge commit is, the `createdAt` of the later `lastChange` of
  both versions, the description `{"en":"Merge"}`, no metadata and no signatures; it may have no changes;
- its changes follow from a three-way merge with the **merge base**, the best common ancestor
  (one no other common ancestor follows); several best common ancestors form a **virtual merge
  base** (below).

Two tips also conflict where a change set of the one since the merge base has a precondition
(section 4) naming an entity the other one changed or removed since the merge base: its full
representation is other than in the merge base, or it is gone. Such a change set applied only while
the entity was as it read it; the owner decides, with a change set on one of the tips.

Two tips also conflict where a change set of the one since the merge base is signed by a key that a best common
ancestor names for a party, while the other tip, still having that party, no longer names it for it, or names it as
a key not valid at the later of the change set's `createdAt` and the `lastChange` of the other version: a key removed
or expired on one branch, e.g. a signing key whose certificate was removed (8.6), carries no change set of the other
branch into the merge. Keys a branch added itself since the merge base are not compared; a party the other tip
removed conflicts as its removal does. The owner decides, with a change set signed anew on one of the tips.

Several best common ancestors, in the order of tips, are merged one after the other: the first
with the second, with their own merge base (calculated the same way), the result with the third,
and so on. This virtual merge base compares like the three-way merge below, but never conflicts:
where they conflict, it has the **conflict marker** `{"@conflict": {"base": …, "left": …, "right": …}}`
(absent values left out), which equals no value of a version, so that the merge of the tips conflicts
there unless both tips have the same:

- a property both changed differently has the conflict marker as its value;
- an entity one of them removed and the other one changed, or moved by both, or moved by one and
  changed by the other, has the conflict marker of its properties as its only property, under the
  parent of the first one having it;
- otherwise an entity both have under the same parent takes the merged properties, unless it is a
  conflict marker as a whole in their own merge base: then it is one again, unless both have it the
  same; one moved by one of them only, unchanged by the other, is as the one that moved it has it; one
  only one of them has is kept, unless the other one removed it unchanged.

An entity that is a conflict marker as a whole in the merge base conflicts as a whole: the tips
conflict there, unless both have it the same, and it is merged neither property by property nor
element by element, as the absent properties of the marker are no values of the common ancestors.

The three-way merge compares every entity a change set addresses (section 4.1), by its type and
identification, without its embedded children and without `lastChange`, property by property,
absent being a value of its own. Identifications are compared as their type compares them, not as
texts: `DE-ABC` and `DE*ABC` are the same e-mobility provider, most identifications are the same
without case; `@id` itself is therefore not compared, an entity keeps it as the first version writes
it, and an added entity names its parent as the second version writes it:

- a property only one version changed takes that change; both changed it alike, it is kept once;
  both changed it differently, they **conflict**, unless it is an array of identified elements (section 4)
  in all three, an absent one counting as empty (but not in an entity that is a conflict marker as a whole,
  see above), and it is neither the keys of a party nor `templateIds` nor `treeHashAlgorithms` nor the `urls` of a roaming network, whose order is content: then the merge is
  the first version's array with the changes of the second one against the base, element by element,
  taken in the order of the second one: an element it removed is removed, unless the first one changed it; one it
  added is added (section 4), unless the first one added it differently; one it changed is replaced, unless
  the first one changed it, too: then objects merge property by property, each as a whole, else they
  conflict; the second one changing what the first one removed conflicts. A virtual merge base merges
  arrays the same way;
- an entity only one version added is added, with what it embeds, unless the other one removed
  where it is added; one removed is removed, unless the other one changed it; both added it with
  different properties, they conflict; moved to another parent by one version only, it is
  removed and added again, unless the other one changed it.

The changes are written in this order: `Add` (of the topmost added entities, with what they
embed, in the order of the second version), the changes of properties (in the order of the first
version, properties in the order of the union of their names), removals and additions of moved
entities, `Remove` (of the topmost removed entities). A property whose old and new values are both
arrays of identified elements (absent counting as empty), except the keys of a party, `templateIds`, `treeHashAlgorithms` and `urls`, is changed by
`RemoveElement` of the removed elements (in their old order), then `AddElement` of the added ones and
`UpdateElementProperty`/`RemoveElementProperty` of the changed objects, property by property in the
order of the union of their names, or `ReplaceElement` of other changed elements (in the new order),
unless these are more than the elements of the new value, or applied in this order they do not give
exactly the new value; then, as every other property, by `UpdateProperty`/`RemoveProperty`. Their
`oldValue` is the value they find. A merge commit MUST be refused unless it is the merge of its parents as calculated here,
exactly, and neither of them follows the other: one of two such commits was no tip, and their merge would raise the
revision without the signature of any owner. Conflicting tips stay until an owner commits a change set to one of them that resolves
the conflict, e.g. taking the value of the other one.

**No conflict from a change set.** A server commits a change set made for another version than the head, another tip
or an older commit, only when the commit it would make merges with the head as calculated here: the three-way merge,
the preconditions and the keys of both, with their merge base. Otherwise it MUST refuse the change set and keep
nothing of it, and answers that it conflicts, with the conflicts (POI_API: `409 Conflict`, `{status: "Conflict",
description, head, conflicts}`); its owner prepares it again for the head (rebased, section 4). The head is the first
tip, the one of the highest revision: a branch conflicting with the head, which its owner extended alone until its
revision was the highest, would become the head, and every commit of the others since the branch parted would fall
out of it, a party removed since returning. A change set made for another tip that resolves its conflict with the head
merges with the head, and is committed. A change set made for the head conflicts with nothing.

**Too old.** A server MUST also refuse a change set made for another version than the head when that version is more
than a limit of revisions behind the head, the server's choice (1,000 by default), or does not follow the commit of
the latest checkpoint it holds (section 10), nor is it: the owner prepares it again for the head (POI_API: 422, as for
a change set that fits no version). So no branch starts where the history is long settled, whose merge with every
later tip would walk back to it, and which would keep the history from being compacted (10.6).

**Conflicting tips and quorum-anchored head selection.** Conflicting tips come only from the commits of different
servers: two servers each took a change set without conflict with its own head, which conflict with each other. A
server appends the commit of another server also where it conflicts with its head, and whatever version it follows
(5.2), as the other server took it by its own head: refusing it would part their histories for good, and a limit of
each would part them where their heads differ. To prevent a server pushing commits on a conflicting side branch from
displacing a quorum-backed head simply by inflating `revision`, the **head** (`tips[0]`) is chosen by **quorum-anchored
order**, while the `parentIds` of any merge commit continue to use canonical commit order (`revision` descending,
ordinal `@id` ascending) so that a merge commit depends on its two parent commits alone:

- A commit `C` leading to version `V` is **quorum-backed** at evaluation time `at` when `V.operator` names party
  signing keys (`signingKeyCertificates`, or `signingKeys` where it names no certificates) and `minConsensus` different
  holders of those keys (counted per holder as in 4.1, each key allowed to sign for `party`) vouched for `C` in the
  role `roamingNetworkOperator` across: valid commit signatures on `C` covering sufficient signatures of its change set
  (key valid at `signedAt`, 5.4), valid checkpoint
  signatures on a held checkpoint of `C` (key valid at `signedAt`, 10.2), and valid root attestations of `C` (`subject`
  absent, matching an `effectiveTree` ETag of `C`, valid at `at`, key valid at `signedAt` and `at`, 8.5).
- The **quorum-anchored revision** of a tip `T` at `at` is the highest `revision` among the quorum-backed commits that
  `T` is or follows (`C` ∈ ancestors of `T`, `T` included), or absent when none of them is quorum-backed.
- Tips are ordered for head selection first by their quorum-anchored revision descending (any tip with one preceding a
  tip without one), and among equal ones by canonical commit order (`revision` descending, ordinal `@id` ascending).
  Adding a commit signature, checkpoint or root attestation re-evaluates which tip is the head.

Conflicting tips stay until an owner resolves the conflict with a change set on one of them, which then merges with the
head, or until compaction prunes an abandoned side branch left behind by the quorum-backed history (10.6). The merge of
two tips depends on these two commits alone: a server MAY remember that two tips conflict, with their conflicts, until
one of them is no tip any longer, instead of merging them again with every commit.

### 5.4 Signatures

A commit can be signed by several parties, each on its own, in any order: the server that made
it, a roaming network operator that received the data of a charging station operator and checked
it, the charging station operator itself, or others.

```json
{ "role": "roamingNetworkOperator", "signer": "DE*RNO", "signedAt": "2026-10-12T13:00:00.000Z",
  "algorithm": "Ed25519", "keyId": "rno", "changeSetSignatures": [ "alpha", "beta" ], "value": "<Base64>" }
```

- **role:** `leader`, `roamingNetworkOperator`, `chargingStationOperator` or another one.
- **signer:** optional, e.g. the identification of an operator, a text.
- **signedAt:** MUST be written as `yyyy-MM-ddTHH:mm:ss.fffZ`, as it is signed as text.
- **changeSetSignatures:** the signatures of the change set the signature covers, by their `keyId`s, in the order it
  covers them (`commitSignature/v2`). A signature of a commit without a change set (a genesis) or of a merge, and
  every signature of a checkpoint, names none (`commitSignature/v1`).

A reader MUST refuse a signature naming another property, whatever else it names being signed by nobody, a `signer`
that is not a text, `changeSetSignatures` that are no array of texts, name an empty `keyId` or one twice, or belong
to a signature of a checkpoint, a genesis commit or a merge commit, and, embedded in a commit or a checkpoint, a signature naming its `@context`. Written
alone, a signature naming `changeSetSignatures` has the `@context` `commitSignature/v2`, one naming none
`commitSignature/v1`.

The signature input of a signature naming `changeSetSignatures` is the canonical JSON of

```json
{ "@context": "https://open.charging.cloud/contexts/wwcp/roamingNetwork/commitSignature/v2", "algorithm": "…", "keyId": "…",
  "role": "…", "signer": "…", "signedAt": "…", "changeSetSignatures": [ "…", … ],
  "commit": <the commit with its @context, its @id and exactly the signatures of its change set named, in that order,
             without the signatures of the commit> }
```

and of one naming none

```json
{ "@context": "https://open.charging.cloud/contexts/wwcp/roamingNetwork/commitSignature/v1", "algorithm": "…", "keyId": "…",
  "role": "…", "signer": "…", "signedAt": "…",
  "commit": <the commit with its @context, its @id and the signatures of its change set, without the signatures of the commit> }
```

So every signature covers the commit identification, the ETags of the resulting version, the
change set and **the signatures of the change set**: whoever signs a commit confirms the data
together with who signed it. The verification rules of section 4 apply.

A commit signature names the signatures of the change set it covers, `changeSetSignatures`: their `keyId`s, in the
order it covers them. Its input is the commit with exactly those signatures of its change set, in that order. A
signature counts only when the signatures it names meet the requirements of the change set (section 4), checked by
the keys of the version the change set applies to; a server not holding that version, as for the head of a snapshot,
takes only signatures naming every signature of the change set it holds, refusing others as `The version the change
set of the commit '<commitId>' applies to is not held here, so a signature of the commit must name every signature of
its change set!`, and takes no further signatures of that change set, which it can not check either, also not with
the commit taken again: `The version the change set of the commit '<commitId>' applies to is not held here, so it
takes no further signatures of its change set!`. A server holding a commit takes further
valid signatures of its change set, one of each key, the first, ordered as below, so that commits taken from several
servers hold all of them and every commit signature can be checked against the ones it names: with a quorum of two
of three, a commit signed over the signatures of A and B at one server and one signed over those of A and C at
another end up as one commit holding A, B and C, each commit signature checked against the two it names. A signature
not naming them (`commitSignature/v1`) covers every signature of the change set in the order the commit holds them,
and a server adds none to a commit holding such a signature.

A server MUST verify every signature of a commit before it takes the commit,
and MAY require signatures in certain roles. Signatures added to a commit or a checkpoint a server holds are taken one
of each key in each role, the first: another one of the same key and role, also at another time, is no new signature.
A commit or checkpoint read keeps the signatures it comes with, all of them, so that none is dropped unseen: they are
checked where it is verified, a quorum counting each holder once and witnesses each once (10.2), and a twin of a
signature adds nothing to either. A signature counts for a
required role only by a key that may sign in it, as far as the version tells: in the role `roamingNetworkOperator` a
signing key certified for the RNO (8.6), in the role `chargingStationOperator` a signing key of the operator its
`signer` names; who leads or witnesses, no version says, and the server judges by the keys it trusts. A signature is
verified by the keys of the version
the commit leads to: for the head of a snapshot the version of the snapshot, as an attestation is
verified in the version it attests; a signature added later to a commit, in the version of that
commit. Signatures added later are sent with
`signCommit` over the WebSocket or `POST …/history/commits/{commitId}/signatures`, naming only signatures of the change
set the server holds, and pushed on the topic `commitSignatures`, together with the signatures of the change set the
commit holds (`changeSetSignatures`), which the receiving server takes first.

A change set committed at two servers at the same time is one commit, as its identification leaves the signatures
out, held at each with the signatures made there. As a commit signature covers the signatures of the change set it
names in their order, a server MUST commit a change set whose signatures it gathered while it waited (4.2) with the first
one, of whoever gave it to be signed, first and the others ordered by `keyId` (ordinal): servers holding the same
signatures, gathered in another order, so sign the same commit; a change set given complete at once keeps its order.
A server SHOULD sign the commit it holds of a change set it commits, also when taken from another one first, as it
signs its own; and servers following one another SHOULD exchange the signatures of the commits both hold: those added
later as they come, sending the commit with them along to the other server, which takes the ones it lacks, and once
connected those of the latest commits both hold (POI3: the 16 latest each of them names,
`ExchangeSignaturesOfLatestCommits`), the signatures of their change sets included, so that each ends up with all
of them.

### 5.5 The commits missing elsewhere, and what a read may cost

A server fetches the commits it misses from another one by naming the commits it holds, **`have`**
(`GET ~/history/commits?have={commitId,…}&max={n}`, `commits {have, max?}` over the WebSocket): its tips, its
latest commits and older ones at growing distances, and its root, as `GET ~/history/haveIds` and `haveIds` list
them. The answer is every commit that neither is one of them nor is followed by one, parents before their
children, at most `max`; the server fetches the rest after the last one. Commits unknown to the other server are
skipped; none of them known is `NotFound` (404), and it starts from a checkpoint (10.5).

- A server names **at most 1,000** commits held, the tips first, and MAY refuse a request naming more (400,
  `FormatViolation`), as a server takes them from anybody who asks. Each one counts once, and so does every one of
  `have` given more than once over HTTP (`have=a&have=b` is `have=a,b`).
- A page SHOULD cost about the commits it returns, not the whole history: a server catching up from the root, or one
  naming its root alone, asks for every commit page by page, each after the last one of the page before. POI3 keeps
  for each commit how many of the first commits it is or follows, one after the other from the first, and walks only
  the commits after those: down from the commits held, and then in their order until the page is full.
- Whoever reads a history may be anybody, as the reads are public: a server SHOULD answer them from one state of the
  history without waiting for a commit, which may hold the history for long, merging or syncing to a disk, and
  bound what one request costs it. POI3 answers every read from an immutable view, checks the signatures of a change
  set waiting (4.2) once per change set, signatures and head, keeps the 16 views without parts per version of an
  entity asked for last, aggregates as a batch over the WebSocket only the requests of actions that change something or set a status
  (`setStatus`, `commitChangeSet`, `signCommit`, `signCheckpoint`, `coSignChangeSet`, `addPendingSignatures`,
  `withdrawChangeSet`; a batch of another action is refused with `NotSupported`), stops processing a batch whose
  answers exceed 4 MiB or whose connection closed, and returns at most 1,000 entries of a list searched or paged, for
  a search of at most 16 words of 256 characters together; each of these limits is the server's to choose.
- A server MAY limit the reads that cost what they return of each client: snapshots of the head and of checkpoints,
  pages of commits and of their metadata, segments of the archive, and views without parts it does not keep. Over
  HTTP it answers one beyond with 429 Too Many Requests and `Retry-After`, over the WebSocket it MAY wait, and answer
  `GenericError` where it would wait too long; a client SHOULD wait as long as told and ask again. POI3 takes 600
  of them per client and minute, all at once as well, a client by its address, an IPv6 one by its /64, behind a
  trusted proxy the one the proxy names; over the WebSocket it waits 10 seconds at most.


## 6. Examples

A roaming network `rn1` named "Example", created 2026-01-01T00:00:00Z, with one operator `DE*GEF`,
one pool, one station and one EVSE `DE*GEF*E1*1` of 22000 W and 230.5 V.

**Content** (canonical JSON):

```json
{"@context":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/v1","@id":"rn1","chargingStationOperators":[{"@id":"DE*GEF","chargingPools":[{"@id":"DE*GEF*P1","chargingStations":[{"@id":"DE*GEF*S1","EVSEs":[{"@id":"DE*GEF*E1*1","created":"2026-01-01T00:00:00.000Z","lastChange":"2026-01-01T00:00:00.000Z","maxPower":22000,"maxVoltage":230.5}],"created":"2026-01-01T00:00:00.000Z","lastChange":"2026-01-01T00:00:00.000Z"}],"created":"2026-01-01T00:00:00.000Z","lastChange":"2026-01-01T00:00:00.000Z"}],"created":"2026-01-01T00:00:00.000Z","lastChange":"2026-01-01T00:00:00.000Z","name":{"en":"Charging Station Operator 'DE*GEF'"}}],"created":"2026-01-01T00:00:00.000Z","lastChange":"2026-01-01T00:00:00.000Z","name":{"en":"Example"}}
```

**ETags:**

```
json:sha256:hex:5592afaf5dfcceebc17c8a29f4493e061406f648b76a6fee8b6fe15d553c7108
cbor:sha256:hex:567697f19947efa4679a0e401e1e7c5f528ffb7ca0d3d7928d3b2ed02abef52d
effectiveTree:sha256:hex:84acb445aa41df13e83b7af61f25a8387dc65c0c7e83b29b907e9ed06045b44a
```

**Genesis commit:** the SHA-256 of

```json
{"@context":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/commit/v3","eTags":[["json","sha256","hex","5592afaf5dfcceebc17c8a29f4493e061406f648b76a6fee8b6fe15d553c7108"],["cbor","sha256","hex","567697f19947efa4679a0e401e1e7c5f528ffb7ca0d3d7928d3b2ed02abef52d"],["effectiveTree","sha256","hex","84acb445aa41df13e83b7af61f25a8387dc65c0c7e83b29b907e9ed06045b44a"]],"revision":0,"roamingNetworkId":"rn1"}
```

is the commit identification `498e076a90b8d71254c017a80d164442abaa99b4d11d4deb9b8c86576917c29a`.

**Leader signature** of the genesis commit, with the Ed25519 key of the private seed
`101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f` (public key, Base64:
`d3bocLkzVPKgskwj8qNsxOgOIjIYwbl5Jv3QGDlqK5s=`), key identification `leader`, signer
`leader.example.org`, signed at 2026-10-12T12:00:00.000Z. Signature input:

```json
{"@context":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/commitSignature/v1","algorithm":"Ed25519","commit":{"@context":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/commit/v3","@id":"498e076a90b8d71254c017a80d164442abaa99b4d11d4deb9b8c86576917c29a","eTags":[["json","sha256","hex","5592afaf5dfcceebc17c8a29f4493e061406f648b76a6fee8b6fe15d553c7108"],["cbor","sha256","hex","567697f19947efa4679a0e401e1e7c5f528ffb7ca0d3d7928d3b2ed02abef52d"],["effectiveTree","sha256","hex","84acb445aa41df13e83b7af61f25a8387dc65c0c7e83b29b907e9ed06045b44a"]],"revision":0,"roamingNetworkId":"rn1"},"keyId":"leader","role":"leader","signedAt":"2026-10-12T12:00:00.000Z","signer":"leader.example.org"}
```

Signature value:

```
x/h7//+MgkH18ljzmyXAIoirilwduHRjK9j/9/vKZIOPyO2Ir1eSbvfFkj1kSy9TwTIeMdqLAU22aOj7g1cGAA==
```

**A commit signature naming the signatures of its change set** (`commitSignature/v2`, section 5.4). A change set
setting the `dataSource` of `rn1` to `https://rno.example/data`, created at 2026-10-12T12:30:00.000Z, identification
`c4ec27782f88544d59e3a778cd3fd165b0cef76eaf868132aebe1c426c1367f1`, signed with the Ed25519 keys of the private seeds
`606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f` (`alpha`),
`707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f` (`beta`) and
`808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f` (`gamma`), in that order, is committed on the
genesis commit as `80556c12545e408a7e3ae2dc1e67fd678775d8fc92458d9b6a5b5c20de005476`. A leader signs it, with the key above, signed at
2026-10-12T13:00:00.000Z, where only the signatures of `alpha` and `gamma` came in: it names them,
`"changeSetSignatures":["alpha","gamma"]`. Signature input, the same whether the commit holds the signature of
`beta` as well or not:

```json
{"@context":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/commitSignature/v2","algorithm":"Ed25519","changeSetSignatures":["alpha","gamma"],"commit":{"@context":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/commit/v3","@id":"80556c12545e408a7e3ae2dc1e67fd678775d8fc92458d9b6a5b5c20de005476","changeSet":{"@id":"c4ec27782f88544d59e3a778cd3fd165b0cef76eaf868132aebe1c426c1367f1","afterETags":[["json","sha256","hex","e1dd51bdced17d4e18f61fa384ba3a80b1c50348a51d1bda5726ce391cd59dda"],["cbor","sha256","hex","860d40352dbd5e159c29632854d0f3b728fc9519105b64f9eb564defe1ed2838"]],"beforeETags":[["json","sha256","hex","5592afaf5dfcceebc17c8a29f4493e061406f648b76a6fee8b6fe15d553c7108"],["cbor","sha256","hex","567697f19947efa4679a0e401e1e7c5f528ffb7ca0d3d7928d3b2ed02abef52d"]],"changes":[{"entityId":"rn1","entityType":"RoamingNetwork","kind":"UpdateProperty","newValue":"https://rno.example/data","oldValue":null,"propertyName":"dataSource"}],"createdAt":"2026-10-12T12:30:00.000Z","roamingNetworkId":"rn1","signatures":[{"algorithm":"Ed25519","keyId":"alpha","value":"QkFJ/W4Yy4JK0/mQupdWfXkcpCHUtFOu/yA8sVxyrh0D8UlZZGnV/7j8/Xc82OkT+N/hThojdwU9c0zHBvgjBw=="},{"algorithm":"Ed25519","keyId":"gamma","value":"55NArhj/en7gWw91ZOxGjzMvu+FqIDf4ch7qluaFGcMO/v2ZdwjISGUIlX69wEzNwSoovu3ChfwVU9bs7HHDCQ=="}]},"eTags":[["json","sha256","hex","e1dd51bdced17d4e18f61fa384ba3a80b1c50348a51d1bda5726ce391cd59dda"],["cbor","sha256","hex","860d40352dbd5e159c29632854d0f3b728fc9519105b64f9eb564defe1ed2838"],["effectiveTree","sha256","hex","7c1904731924aa204a337b38bc0c3bbd5ed19fe063b7ea997bcbaeb6ed8bdb07"]],"parentIds":["498e076a90b8d71254c017a80d164442abaa99b4d11d4deb9b8c86576917c29a"],"revision":1,"roamingNetworkId":"rn1"},"keyId":"leader","role":"leader","signedAt":"2026-10-12T13:00:00.000Z","signer":"leader.example.org"}
```

Signature value:

```
HbXICPFSojEsAljuUhBFu/ap1DMjdt02m91TBpBaW1lScuIcdlWVDIfyqNIbAcbdsDg8zD/fuwYPVnkMiuDrCA==
```

**Effective tree** (section 8.2). The EVSE names no templates, so the effective content is the content.
Every child array has one child, whose digest, `SHA-256(0x00 || skeleton)`, is the root of the array.
Bottom-up, the skeletons and their digests:

```json
{"@id":"DE*GEF*E1*1","created":"2026-01-01T00:00:00.000Z","lastChange":"2026-01-01T00:00:00.000Z","maxPower":22000,"maxVoltage":230.5}
```

EVSE: `f37f52daaf5db8a3db648ac8ea7f3ef9955a1afff133803d1a9ff84b99fdc443`

```json
{"@id":"DE*GEF*S1","EVSEs":{"@merkleRoot":"f37f52daaf5db8a3db648ac8ea7f3ef9955a1afff133803d1a9ff84b99fdc443","@size":1},"created":"2026-01-01T00:00:00.000Z","lastChange":"2026-01-01T00:00:00.000Z"}
```

charging station: `d111c66efd73a1ff910cf674270046cfe3b6a2e0cab85034993df80025623f40`

```json
{"@id":"DE*GEF*P1","chargingStations":{"@merkleRoot":"d111c66efd73a1ff910cf674270046cfe3b6a2e0cab85034993df80025623f40","@size":1},"created":"2026-01-01T00:00:00.000Z","lastChange":"2026-01-01T00:00:00.000Z"}
```

charging pool: `8d4f6ed9ca2ffabf1862488a9cff9c8a224a86a247a9bb48b33751d0df5042fe`

```json
{"@id":"DE*GEF","chargingPools":{"@merkleRoot":"8d4f6ed9ca2ffabf1862488a9cff9c8a224a86a247a9bb48b33751d0df5042fe","@size":1},"created":"2026-01-01T00:00:00.000Z","lastChange":"2026-01-01T00:00:00.000Z","name":{"en":"Charging Station Operator 'DE*GEF'"}}
```

charging station operator: `d76ebfb110df2bf7c0db6194f69dc563ab2349189580ccfa0a1292e71d90d3fd`

```json
{"@context":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/v1","@id":"rn1","chargingStationOperators":{"@merkleRoot":"d76ebfb110df2bf7c0db6194f69dc563ab2349189580ccfa0a1292e71d90d3fd","@size":1},"created":"2026-01-01T00:00:00.000Z","lastChange":"2026-01-01T00:00:00.000Z","name":{"en":"Example"}}
```

roaming network, the root: `84acb445aa41df13e83b7af61f25a8387dc65c0c7e83b29b907e9ed06045b44a`, the
`effectiveTree` ETag above.

**Attestation** (section 8.5) of the genesis commit by the roaming network operator, with the Ed25519 key
of the private seed `202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f` (public key, Base64:
`Kay64UG8yvCyLhqU000LxzYeUm0L/hLIl5S8kyKWbdc=`), key identification `rno`, signer `DE*RNO`, signed at
2026-10-17T18:00:00.000Z, valid until 2026-10-17T18:15:00.000Z. Signature input:

```json
{"@context":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/attestation/v1","algorithm":"Ed25519","commitId":"498e076a90b8d71254c017a80d164442abaa99b4d11d4deb9b8c86576917c29a","eTag":["effectiveTree","sha256","hex","84acb445aa41df13e83b7af61f25a8387dc65c0c7e83b29b907e9ed06045b44a"],"keyId":"rno","revision":0,"roamingNetworkId":"rn1","role":"roamingNetworkOperator","signedAt":"2026-10-17T18:00:00.000Z","signer":"DE*RNO","validUntil":"2026-10-17T18:15:00.000Z"}
```

Signature value:

```
enreFD6NAwKbGJBHryNsNNtgFn2wbVlI+w1PqplrkNzmnFSMPrvRp+AC1XVmUdeZ6jYh9BD1VoP/Iihq2YJ1CA==
```

**Key statement** (section 8.6) of the roaming network operator `DE*RNO`: its Ed25519 identity key of the
private seed `303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f` (public key, Base64:
`i7BOHBuD3d8xH1vN33xQ7ePAgC9H7HluKhMc9BKY2fM=`, `@id`
`1ef48003e1c482f88fa9f4ecb3d9cdeeb2037d3be4550ad6ee1854a2c5b0b802`), stated with itself, `minConsensus` 1, signed at
2026-10-17T00:00:00.000Z, valid until 2026-11-16T00:00:00.000Z. Signature input:

```json
{"@context":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/keyStatement/v3","algorithm":"Ed25519","identityKeys":[{"@id":"1ef48003e1c482f88fa9f4ecb3d9cdeeb2037d3be4550ad6ee1854a2c5b0b802","key":"owEBIAYhWCCLsE4cG4Pd3zEfW83ffFDt48CAL0fseW4qExz0EpjZ8w=="}],"keyId":"1ef48003e1c482f88fa9f4ecb3d9cdeeb2037d3be4550ad6ee1854a2c5b0b802","minConsensus":1,"roamingNetworkId":"rn1","roamingNetworkOperatorId":"DE*RNO","signedAt":"2026-10-17T00:00:00.000Z","validUntil":"2026-11-16T00:00:00.000Z"}
```

Signature value:

```
ismqBONH+YxKTywJdYYovEUT6JkZQ4t0xl3nGB8cJTfn3d7hTX/PoUjO+518kESsmgHuRZ4aenyMRutWKfinCw==
```

**Key statement of a quorum** (sections 4.1 and 8.6): the same identity key of the holder `Alpha` and the
Ed25519 identity key of the holder `Beta` of the private seed
`707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f` (`@id`
`a287cebcd93b836a712b6393a914a86e63516d401285f3c642f734a28146f83f`), `minConsensus` 2, signed by both identity
keys. Signature input of `Alpha`:

```json
{"@context":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/keyStatement/v3","algorithm":"Ed25519","identityKeys":[{"@id":"1ef48003e1c482f88fa9f4ecb3d9cdeeb2037d3be4550ad6ee1854a2c5b0b802","holder":"Alpha","key":"owEBIAYhWCCLsE4cG4Pd3zEfW83ffFDt48CAL0fseW4qExz0EpjZ8w=="},{"@id":"a287cebcd93b836a712b6393a914a86e63516d401285f3c642f734a28146f83f","holder":"Beta","key":"owEBIAYhWCAc5WpIyC/5kWKhS8VEYSZ05dYfuTF+ZdQFV4D9vLTcNQ=="}],"keyId":"1ef48003e1c482f88fa9f4ecb3d9cdeeb2037d3be4550ad6ee1854a2c5b0b802","minConsensus":2,"roamingNetworkId":"rn1","roamingNetworkOperatorId":"DE*RNO","signedAt":"2026-10-17T00:00:00.000Z","validUntil":"2026-11-16T00:00:00.000Z"}
```

Signature values of `Alpha` and of `Beta`, whose input has its own `keyId`:

```
FZyTQgtDgx3qvcVnBwQU0c4iyNT4CLIWXg1Lr/oF/YLMyRNwZXuWIhwusnDim5eW7++hApGcyrbeGruURLGQAg==
IAYgeNI2NS/atdxYZW8ty/1IjBUTTqmkjE0tgW3fjs+3xDbaIhZrsHLWVV9y7MyMrD2K8zKpJ2w1P0DNzjo1Dw==
```

**Certificate of a signing key** (section 8.6): the signing key of the attestation above, `@id`
`ea671729aa29c6140b5129b8d59e13fd9fbd4b96e37b3c5185fb11c3eeeac554`, of the holder `Alpha`, valid until
2027-10-17T00:00:00.000Z and for the `party` only, certified by the identity key of `Alpha` at
2026-10-17T00:00:00.000Z. Signature input:

```json
{"@context":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/signingKeyCertificate/v2","algorithm":"Ed25519","keyId":"1ef48003e1c482f88fa9f4ecb3d9cdeeb2037d3be4550ad6ee1854a2c5b0b802","roamingNetworkOperatorId":"DE*RNO","signedAt":"2026-10-17T00:00:00.000Z","signingKey":{"@id":"ea671729aa29c6140b5129b8d59e13fd9fbd4b96e37b3c5185fb11c3eeeac554","holder":"Alpha","key":"owEBIAYhWCAprLrhQbzK8LIuGpTTTQvHNh5SbQv+EsiXlLyTIpZt1w==","notAfter":"2027-10-17T00:00:00.000Z","usages":["party"]}}
```

Signature value:

```
QndT4IDJA/YPtnq47eZKRvELDUDEiXkEe9qHTzgIkjwNYPhkKuaTksr8iOb4aqahqS/+QSzcjJVx0M6bz5jICg==
```

**Trust anchor** (section 8.6) of the example, at two servers, with the identity key of the key statement above:

```json
{"@id":"rn1","@context":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/trustAnchor/v2","urls":["https://hub.example/poi/RNs/rn1","https://mirror.example/poi/RNs/rn1"],"keys":["1ef48003e1c482f88fa9f4ecb3d9cdeeb2037d3be4550ad6ee1854a2c5b0b802"],"name":{"en":"Example"}}
```

Its QR code, 223 bytes of CBOR:

```
WWCP/TA-2:*+KJ684VC:KE:A6/PD-FF$FGW24.+U3M0-$O1JV%LLP-T2OR-7U%J0WP7ZXAW7RI33:PKFFMRD0..DF$D4IK1$CM2D$9FQ$DTVDMVC.KE5REG8FA9DIWENPEJ/5B9DOICB$CBECP9ESZCS9EHDDAIACPE:KEJB6XF4MWEW9E0G7 :5*ED0LEPJEB$CBECP9ESZCS9EHDDAIACPE:KE3B6D68-3E7WEBAFB9FA9DIWENPEJ/5/3E1$C+%5 8D$KEZED:1DRPC34E.TCUPCG/DB$CLWE10684F98E0LEBECZEDV2D7$CK4F-KE/:56LE QEAC8NPC04E00651
```

**Station proof** (section 8.4)
 of `DE*GEF*S1`: every child array on its path is partial with one leaf at
index 0 and an empty audit path; the station is complete. A verifier calculates the root above from it and
checks it against the attestation, which it embeds:

```json
{ "@context": "https://open.charging.cloud/contexts/wwcp/roamingNetwork/proof/v1",
  "hashAlgorithm": "sha256",
  "commitId": "498e076a90b8d71254c017a80d164442abaa99b4d11d4deb9b8c86576917c29a", "revision": 0,
  "roamingNetwork": {
    "@context": "https://open.charging.cloud/contexts/wwcp/roamingNetwork/v1", "@id": "rn1",
    "name": { "en": "Example" },
    "created": "2026-01-01T00:00:00.000Z", "lastChange": "2026-01-01T00:00:00.000Z",
    "chargingStationOperators": { "@size": 1, "@leaves": [ { "@index": 0, "@auditPath": [], "@entity": {
      "@id": "DE*GEF", "name": { "en": "Charging Station Operator 'DE*GEF'" },
      "created": "2026-01-01T00:00:00.000Z", "lastChange": "2026-01-01T00:00:00.000Z",
      "chargingPools": { "@size": 1, "@leaves": [ { "@index": 0, "@auditPath": [], "@entity": {
        "@id": "DE*GEF*P1", "created": "2026-01-01T00:00:00.000Z", "lastChange": "2026-01-01T00:00:00.000Z",
        "chargingStations": { "@size": 1, "@leaves": [ { "@index": 0, "@auditPath": [], "@entity": {
          "@id": "DE*GEF*S1", "created": "2026-01-01T00:00:00.000Z", "lastChange": "2026-01-01T00:00:00.000Z",
          "EVSEs": [ { "@id": "DE*GEF*E1*1", "maxPower": 22000, "maxVoltage": 230.5,
                       "created": "2026-01-01T00:00:00.000Z", "lastChange": "2026-01-01T00:00:00.000Z" } ]
        } } ] } } } ] } } } ] } },
  "attestations": [ <the attestation above> ] }
```

**Price statement** (section 12) of the EVSE `DE*GEF*E1*1` by its operator `DE*GEF`: the energy price of its
charging tariff `DE*GEF*T1` is 0.39 per kWh, valid from 2026-10-19T12:00:00.000Z until
2026-10-19T12:15:00.000Z, the first statement of the EVSE. Signed with the Ed25519 signing key of the
private seed `404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f` (public key, Base64:
`JUO5L/EJVRFHatyDadtt3JM2ZaEZeN2hQE7hBmypVZ0=`, `@id`
`8cb46c0f98440da34ad4af304431f76c7cb7462fa8fdfd5d6261dc685809220d`), signed at 2026-10-19T11:59:58.000Z.
Signature input:

```json
{"@context":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/priceStatement/v1","algorithm":"Ed25519","entityId":"DE*GEF*E1*1","entityType":"EVSE","keyId":"8cb46c0f98440da34ad4af304431f76c7cb7462fa8fdfd5d6261dc685809220d","priceStatus":{"prices":[{"chargingTariffId":"DE*GEF*T1","elements":[{"priceComponents":[{"price":0.39,"stepSize":1,"type":"ENERGY"}]}]}]},"roamingNetworkId":"rn1","role":"chargingStationOperator","sequence":0,"signedAt":"2026-10-19T11:59:58.000Z","signer":"DE*GEF","validFrom":"2026-10-19T12:00:00.000Z","validUntil":"2026-10-19T12:15:00.000Z"}
```

Signature value:

```
On32sQ3JD5yUHL3CDnc0XA9+wpfEVw9wvXF3exh+rpcWOmBoD/tuvFBmNcolWWV5lOxF54JC5aJ0PmX9gPERAw==
```

Its digest, the SHA-256 of the signature input, `"value"` left out, which the next statement of the EVSE
names as its `previous` and a checkpoint takes as a leaf:
`4cecb5d6ef7506ad518455d13d958c6b892d9fe8e70d1d7901f6fc5aa1d0f880`.

**Genesis of a second epoch** (section 11.3) of the example, with SHA-512 identifications and the signature
algorithms Ed25519 and ML-DSA-65: the SHA-512 of

```json
{"@context":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/commit/v3","eTags":[["json","sha256","hex","5592afaf5dfcceebc17c8a29f4493e061406f648b76a6fee8b6fe15d553c7108"],["cbor","sha256","hex","567697f19947efa4679a0e401e1e7c5f528ffb7ca0d3d7928d3b2ed02abef52d"],["effectiveTree","sha256","hex","84acb445aa41df13e83b7af61f25a8387dc65c0c7e83b29b907e9ed06045b44a"]],"epoch":2,"profiles":{"canonicalization":"styx-canonical-json-v1","checkpoint":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/checkpoint/v1","commit":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/commit/v3","identificationHash":"sha512","priceStatement":"https://open.charging.cloud/contexts/wwcp/roamingNetwork/priceStatement/v1","signatureAlgorithms":["Ed25519","ML-DSA-65"]},"revision":0,"roamingNetworkId":"rn1"}
```

is its commit identification
`ae070918e0d75696682a5d28ecf31216ef8b87a4872740facc3f5945b1c0d9616b1ddaa131d472016d08b2418e4c206700a2d2f9056f977731f4272fe26b8b34`.


## 7. Multi-server history invariants

The HTTP `ETag` of an entity is the SHA-256 of its canonical representation as the roaming network embeds it,
and change sets name it as a precondition (section 4). Across servers without a single leader:

1. **Distributed co-signing (4.2):** pending change sets, their co-signatures, their signed withdrawals and candidate
   `keyStatement` proposals synchronize across peers over the WebSocket of the history, so no single server has to stay
   reachable for a quorum to decide.
2. **Quorum-anchored head selection and compaction (5.3, 10.6):** a conflicting side branch without RNO quorum backing
   cannot displace a quorum-backed head by higher `revision` alone, nor block history compaction once left behind by
   checkpoints or `maxRevisionsBehindHead`.


## 8. Proofs of entities by a signed hash tree

**Purpose.** An e-mobility driver's app that has found a charging station gets one small document:
everything the roaming network says about this station as it is at runtime - the station with its
EVSEs, charging connectors and energy meters with their public keys, the properties its templates give
it, its pool, its operator, the charging tariffs its EVSEs take, the manufacturers and models of the station and of
its energy meters, the transparency software of its energy meters - and an attestation of the roaming network operator. The app checks it
offline, before charging, without the rest of the network; months later, e.g. disputing an invoice,
with the proof of its commit in a checkpoint (10.4).

**Priorities.** With millions of charging stations, a proof grows with the logarithm of the size of
the network, and checking one costs some dozen hash calculations and one signature verification.
Writing may cost more: every version hashes its effective content.

The ETags of section 3 hash a version as one document; a proof of one entity against them needs the
whole version. A commit signature (section 5.4) covers the whole change set, which may be megabytes.
This section therefore adds a hash tree along the entities of a version (8.1 to 8.3), proofs as
pruned versions (8.4), and small signed statements of a tree's root (8.5).

### 8.1 The effective content

The tree is calculated over the **effective content** of a version: its content (section 2) with
every charging pool, charging station, EVSE, charging tariff, parking space and energy meter replaced
by its effective one, as section 9.2 defines them: the properties its templates give it taken in, an
effective pool embedding its effective stations, an effective station its effective EVSEs, an effective
EVSE the charging tariffs that apply to it (`chargingTariffIds`). Templates, groups, offers and every
other entity are as in the content.

The `lastChange` of an effective member in the hash tree follows from the version alone, without the history-derived
`effectiveLastChanges` floors a server keeps for incremental feeds (9.2), so any verifier computes the exact same tree
from a version without its history:

- an EVSE, charging station or charging pool naming no templates, taking no charging tariff of a
  template and embedding only EVSEs, charging stations and energy meters that are themselves, is itself,
  with its own `lastChange`;
- every other one has the latest of its own, those of the templates it names, the one of the template
  whose `chargingTariffId` it takes, those of what it embeds as it is effective (the EVSEs of a charging
  station, the charging stations of a charging pool) and those of its energy meters taking properties of
  templates;
- an energy meter, charging tariff or parking space naming templates has the latest of its own and those
  of its templates.

So every server calculates the same tree.

### 8.2 The tree

With the hash algorithm `H` (8.3), the Merkle tree hash `MTH` of a list of byte strings is the one of
RFC 9162, section 2.1.1:

- `MTH({}) = H("")`;
- `MTH({d}) = H(0x00 || d)`;
- `MTH(D[n]) = H(0x01 || MTH(D[0:k]) || MTH(D[k:n]))` for `n > 1`, `k` the largest power of two
  smaller than `n`.

**Child arrays** are the arrays of entities that change sets add and remove (`Add`, `Remove`):

| Parent | Child arrays |
|---|---|
| roaming network | `chargingStationOperators`, `chargingStationManufacturers`, `eMobilityProviders`, `gridOperators`, `parkingOperators`, `energyMeterManufacturers`, `transparencySoftwareManufacturers`, `conformityAssessmentBodies`, `calibrationLaboratories` |
| charging station operator | `chargingPools`, `chargingTariffs`, `EVSETemplates`, `chargingStationTemplates`, `chargingPoolTemplates`, `chargingTariffTemplates`, `energyMeterTemplates`, `EVSEGroups`, `chargingStationGroups`, `chargingPoolGroups`, `chargingTariffGroups`, `energyMeterGroups`, `chargingTariffOffers`, `parkingSpaces` |
| charging pool | `chargingStations` |
| charging station | `EVSEs` |
| e-mobility provider | `EVSEGroups`, `chargingStationGroups`, `chargingPoolGroups`, `chargingTariffOffers` |
| grid operator | `gridConnectionPoints`, `energyMeterTemplates`, `energyMeterGroups` |
| parking operator | `parkingGarages`, `parkingSpaces`, `parkingSensors`, `parkingSpaceTemplates`, `parkingSpaceGroups`, `parkingProducts` |
| charging station manufacturer | `chargingStationModels` |
| energy meter manufacturer | `energyMeterModels` |
| transparency software manufacturer | `transparencySoftware` |
| conformity assessment body | `certificates` |

Everything else is part of the entity that embeds it: its roaming network operator with its keys,
brands, charging connectors, energy meters, images, keys of parties, opening times.

The **skeleton** of an entity is its JSON as the effective content embeds it, with every child array
replaced by

```json
{ "@merkleRoot": "<MTH of its children's skeletons, lowercase hex>", "@size": <number of children> }
```

the children in the order of the content (the ordinal order of their identifications), each child
as the canonical JSON (section 1) of its own skeleton. An absent child array stays absent; an empty
one is `{"@merkleRoot": "<hex of H(\"\")>", "@size": 0}`.

The **digest** of an entity is `H(0x00 || <canonical JSON of its skeleton>)`, the `MTH` of its
skeleton alone: the leaf hash it is in the tree of its parent. The digest of the roaming network is
the root of the tree, its **`effectiveTree` ETag**: `["effectiveTree", "sha256", "hex", "<digest>"]`,
in text `effectiveTree:sha256:hex:<digest>`, in CBOR `["effectiveTree", "sha256", h'<digest>']`.
Section 6 has an example.

### 8.3 Hash algorithms

- A roaming network names its tree hash algorithms in `treeHashAlgorithms`, an array of the
  algorithms of section 3.1 (`sha256`, `sha384`, `sha512`), at least one, none twice; `["sha256"]` when
  absent. It is a property of the roaming network, owned by the RNO (section 4.1), and part of the
  content: a change set updates and removes it as any other property of the roaming network.
- A version has one `effectiveTree` ETag per algorithm it names, in their order, after its `json`
  and `cbor` ETags. Naming two, e.g. `["sha256", "sha512"]`, lets clients move from one to the other.
- A commit lists them in its `eTags` (section 5.1) and is identified with the context
  `https://open.charging.cloud/contexts/wwcp/roamingNetwork/commit/v3`. A reader MUST refuse a commit without them, and one whose `effectiveTree` ETags
  are not those of its version, of every algorithm it names, in their order.
- Change sets name the `json` and `cbor` ETags of the versions before and after them; a change set MAY
  name `effectiveTree` ETags as well, which are then checked as the others. A precondition (section 4)
  names no `effectiveTree` ETag: an entity has none, and a reader MUST refuse a precondition naming one.

### 8.4 Proofs

A **proof** is the roaming network in its effective content, **pruned**: each child array, at any
depth, is given in one of three forms.

1. **Complete:** the array of its children, each again in any of these forms. The verifier
   calculates the `MTH` of their skeletons.
2. **Pruned:** exactly `{"@merkleRoot": "<hex>", "@size": n}`, as in the skeleton, the root of the
   length of the hash algorithm. The verifier takes it as it is; `@size` 0 only with the root `H("")`.
3. **Partial:** some children with their audit paths (RFC 9162, section 2.1.3):

   ```json
   { "@size": 200000,
     "@leaves": [ { "@index": 4711, "@auditPath": [ "<hex>", … ], "@entity": <the child, in any form> } ] }
   ```

   Exactly these two properties, at least one leaf, the leaves in ascending order of their `@index`,
   each below `@size`, with exactly these three properties. The verifier calculates the root from the
   digest of each child, its `@index` and `@size` and its audit path (RFC 9162, section 2.1.3.2). All of
   them MUST give the same root; the array then is `{"@merkleRoot": <it>, "@size": n}`.

The verifier calculates the digest of the roaming network from the proof, bottom-up, and MUST refuse
the proof unless it is the `effectiveTree` ETag of the algorithm named that an attestation of the root it
trusts, in the role of the roaming network operator (8.5), names, or the `effectiveTree` ETag of a commit a
checkpoint it trusts proves (10.4). Everything the proof gives completely is then attested, and nothing else.
An attestation of a subject (8.5) attests only what the proof gives completely of its subject, the entity with
everything below it; it does not attest the proof. It MUST read the proof with numbers with a
fraction as decimals and strings as strings (section 1).

```json
{ "@context": "https://open.charging.cloud/contexts/wwcp/roamingNetwork/proof/v1",
  "hashAlgorithm": "sha256",
  "commitId": "<commit of the proven version>", "revision": 4711,
  "roamingNetwork": <the roaming network, pruned>,
  "attestations": [ <the attestations of its root (8.5)> ] }
```

`commitId` and `revision` name the proven version, so that the verifier finds the proof of its commit in a
checkpoint (10.4); they are not part of the tree. An attestation counts for the proof only where it names the
same commit and revision, as the proof shows them to whoever checks it, and an attestation of another revision
did not sign them. The CBOR representation has the keys and values of the JSON one.

A **charging station proof** gives completely:

- the roaming network's own properties, with its roaming network operator and its keys;
- the skeletons of the station's operator and pool, and the station with its EVSEs, their energy meters with their
  `signatureMethods` and `publicKeys`;
- the charging tariffs its effective EVSEs name, in the `chargingTariffs` of its operator;
- the manufacturer its `manufacturerId` names with the model its `modelId` names, the energy meter manufacturers the
  energy meters of the station and of its EVSEs name with the models they name, the transparency software releases
  their `transparencySoftwareStatus` names, and the certificates the station and its energy meters name in their
  `certificateIds`, in the skeletons of their manufacturers and conformity assessment bodies;
- the parking spaces it names, of its operator or of parking operators, and the grid connection point of its pool.

All other child arrays are pruned. POI_API serves it as
`GET ~/RNs/{RN_Id}/CSOs/{CSO_Id}/CPs/{CP_Id}/CSs/{CS_Id}/proof` (also `~/RNs/{RN_Id}/CSs/{CS_Id}/proof`;
`…/EVSEs/{EVSE_Id}/proof` and `~/RNs/{RN_Id}/EVSEs/{EVSE_Id}/proof` give the proof of its station), with
`?hashAlgorithm=` one of the network's, the first one by default, and optional comma-separated
`?conformityAssessmentBodyIds=` naming additional conformity assessment bodies (e.g. the notified bodies of
QI-Digital papers, 14.10) whose skeletons are included in `conformityAssessmentBodies`, and optional comma-separated
`?calibrationLaboratoryIds=` naming calibration laboratories (14.10), each included completely as a leaf of a partial
`calibrationLaboratories`, which is pruned otherwise; over the WebSocket as `chargingStationProof {chargingStationId |
EVSEId, hashAlgorithm?, conformityAssessmentBodyIds?, calibrationLaboratoryIds?}`. A body or laboratory named that the
network does not hold is left out, and the verifier of a paper naming it refuses the paper.
It is made for the head of the history, with the attestations of the head valid at the time; the tree of the head is
kept until the head changes.

**Size** (informative): with 5,000 operators, one of them with 200,000 pools of 3 stations with 2 EVSEs
each and 50 tariffs, a station proof has about 13 + 18 + 2 + 2 × 6 audit path hashes, about 1.4 KB as
32-byte digests, plus the skeletons of the network, the operator and the pool and the complete station,
tariffs, manufacturer and software: some 15 to 25 KB of JSON, less in CBOR.

An **offer proof** of an EVSE `EVSE_Id`, optionally for an e-mobility provider `EMobilityProvider_Id`, is a
proof (`proof/v1`) of the same tree giving:

- the roaming network's own properties, with its roaming network operator and its keys;
- the skeletons of the EVSE's operator and effective charging pool (including its runtime `timeZone`), the
  effective charging station with its effective `EVSEs` complete, the effective `chargingTariffs` its EVSEs
  name, `chargingTariffOffers` of the operator **complete** (or absent when none), and in `EVSEGroups`,
  `chargingStationGroups` and `chargingPoolGroups` every group of the operator an offer in the proof names
  (or that group array **complete** whenever a provider's offer names a group with the operator's prefix that
  the operator does not have);
- when `eMobilityProviderId` is requested and in `eMobilityProviders`: that provider's skeleton with its
  `chargingTariffOffers` **complete** (or absent when none), each of its groups named by its offers in its
  `EVSEGroups`, `chargingStationGroups` and `chargingPoolGroups` (or **complete** whenever one of its offers
  names a group with its own prefix that it does not have), and for any group `groupId` of another prefix `X`
  one of its offers names: the party holding `groupId` with `groupId` in its partial group array where it
  exists, else the provider `Q` of prefix `X` with that group array **complete** where `Q` exists, else
  bounding leaves in `eMobilityProviders` proving no provider of prefix `X` exists;
- when `eMobilityProviderId` is requested and not in `eMobilityProviders`: `eMobilityProviders` complete
  (absent when empty) or bounding leaves (`@index` `0`, `@size - 1`, or adjacent `i` and `i + 1`) around each
  of the three canonical spellings `"CC*PPP"`, `"CC-PPP"` and `"CCPPP"`, proving no such provider exists.

All other child arrays are pruned. POI_API serves it as `GET ~/RNs/{RN_Id}/EVSEs/{EVSE_Id}/offerProof` and
`GET ~/RNs/{RN_Id}/CSOs/{CSO_Id}/CPs/{CP_Id}/CSs/{CS_Id}/EVSEs/{EVSE_Id}/offerProof`, with optional
`?eMobilityProviderId=` and `?hashAlgorithm=`, and over the WebSocket as
`offerProof {EVSEId, eMobilityProviderId?, hashAlgorithm?}` (verification in 14.7).

An **absence proof** of one or more target `@id` spellings in a sorted child array `childArray` under an entity path
`[(childArray_0, id_0), …]` is a standard `proof/v1` leading to the attested `effectiveTree` root (8.5) or to a
checkpointed commit's `effectiveTree` ETag (10.4) in which either an ancestor step `(childArray_k, id_k)` along the
path is already proven absent in its parent, or the final parent entity is present and its `childArray` is absent
(`@size == 0`), complete without any target `@id`, or partial (`{@size, @leaves}`) containing for each target spelling
`t` either `@index == 0` with `id_0 > t`, `@index == @size − 1` with `id_{@size−1} < t`, or adjacent leaves
`@index == i` and `@index == i + 1` with `id_i < t < id_{i+1}` (verification in 14.12). `POI_API` serves it as
`GET ~/RNs/{RN_Id}/absenceProof?childArray=…&targetId=…[&path=…&hashAlgorithm=…]` and over the WebSocket as
`absenceProof {path?, childArray, targetIds, hashAlgorithm?}`.

### 8.5 Attestations

An **attestation** states that a version is the one its signer has, at a point in time, with the
`effectiveTree` ETag of one algorithm. Unlike a commit signature, it does not depend on the size of
the change set.

```json
{ "roamingNetworkId": "rn1", "commitId": "<commit id>", "revision": 4711,
  "eTag": [ "effectiveTree", "sha256", "hex", "<digest>" ],
  "role": "roamingNetworkOperator", "signer": "DE*RNO",
  "signedAt": "2026-10-17T18:00:00.000Z", "validUntil": "2026-10-17T18:15:00.000Z",
  "algorithm": "ES256", "keyId": "<key @id>", "value": "<Base64>" }
```

The signature input is the canonical JSON of

```json
{ "@context": "https://open.charging.cloud/contexts/wwcp/roamingNetwork/attestation/v1", "algorithm": "…", "keyId": "…",
  "role": "…", "signer": "…", "signedAt": "…", "validUntil": "…",
  "roamingNetworkId": "…", "commitId": "…", "revision": …, "eTag": [ … ], "subject": { … } }
```

`signer` and `subject` are left out where absent. The `eTag` is written in hex. The context,
algorithms and verification are as in section 4; timestamps are written and signed as in section 5.4. Section 6
has an example.

- **Validity:** an attestation MUST give `validUntil`, not before `signedAt` and at most 24 hours after it; one
  without, or valid longer, MUST be refused. It is valid from its `signedAt` to its `validUntil`: a verifier MUST
  refuse it at a time before it was signed, an attestation of the future being no attestation now, and after its
  `validUntil`. So no attestation outlives the day it was signed, also one of a key revoked since (8.6), and
  `signedAt` being the signer's choice, its key MUST be valid at that time as well (8.6). A server takes an
  attestation of another server signed a few minutes after its own clock, as a change set (4.1); it counts once it
  was signed.
- **Freshness:** a server SHOULD attest its head again before `validUntil`, also without new commits.
  POI3 attests every new head with the `AttestationSigners` of the history, valid for 15 minutes, and
  `RefreshAttestations()` attests the head again where the newest attestation of a signer is older than
  5 minutes.
- **Switch of branches:** a server SHOULD attest by itself only a head that follows the commit it attested
  last, or one the RNO quorum ranks above that commit (section 5.3). A conflicting branch that leads by its
  revision alone, e.g. one pushed by another server, would be quorum-backed by these attestations and lead
  for good. Where nothing was attested yet, e.g. after a restart, a server SHOULD NOT attest by itself a head
  that another tip equals in its quorum rank. POI3 leaves such a head to a deliberate attestation
  (`TryAttest`); attestations of other servers that rank it higher are followed.
- **Trust:** the verifier MUST trust the key of an attestation independently of the proof. A key the
  attested network names proves nothing, as whoever forged the network would name their own; the
  certificate of an identity key it trusts (8.6) names them. The key MUST be one that may sign for the
  `party` (4.1). A version is attested by attestations of its root in the role `roamingNetworkOperator`
  only: one its signer made in another role, e.g. as a witness, does not count for the RNO, nor does one of a
  subject. Of an RNO with a quorum (section 4.1), the verifier MUST take a version only attested by signing
  keys of `minConsensus` different holders, each certified by a trusted identity key of its holder, so that no
  holder vouches for a version alone; each holder attests at its own server, and the servers exchange their
  attestations.
- **Audit:** whoever has the history checks that the commit `commitId` has the attested ETag. An RNO
  attesting a version it does not have is caught by it. A server takes an attestation of another server
  only for a commit it holds, whose version has the attested ETag, with a signature of a key it trusts.
- **Subject:** an attestation MAY attest the digest of one entity instead of the root:
  `"subject": {"entityType": "ChargingStationOperator", "entityId": "DE*GEF", "digest": "<hex>"}`, with
  the `eTag` still naming the root. The effective members of a charging station operator depend only
  on its own templates. So the operator can attest its own node with one of its signing keys (role
  `chargingStationOperator`, `signer` the operator), and a proof giving the operator is checked against it by
  the digest of the operator (`VerifySubject` of POI3). It attests the operator with everything below it, and
  nothing else: not the root, nor what the proof gives above the operator, e.g. the name of the network, its
  operator, the manufacturers, models, transparency software releases and certificates. A verifier MUST NOT take
  it for the root, nor count it for a quorum (8.4). Histories keep only attestations of the root.
- POI_API serves the current attestations, those of the head valid now, as `GET ~/RNs/{RN_Id}/attestations`
  and the WebSocket action `attestations`, accepts attestations of other servers over `addAttestations {attestations}`,
  and pushes every attestation the history takes on the topic `attestations` (action `attestation`); a proof embeds
  those it was made for. Peers verifying attestations with keys they trust exchange both existing and newly signed
  attestations bidirectionally without echoing received ones back to their sender, so that every mirror URL named in a
  trust anchor serves quorum-attested station and offer proofs.
- A **snapshot of the head** (`GET ~/RNs/{RN_Id}/history/snapshot`, the WebSocket action `snapshot`) carries the
  attestations of its head valid when it was made, as `attestations`, absent when there are none, and is of the head
  as far as it is attested: a server attesting its heads itself serves the head it attested last while it attests a
  new one. So whoever starts from it checks its head against the trust anchor (10.5) with the snapshot alone, which a
  second request for the attestations could not, the head having moved on in between. Its `attestations` are read as
  those of a proof: a snapshot whose `attestations` is not an array of attestations that can all be read is refused,
  even where the others attest its head (`TryFromAnchoredSnapshot` of POI3).

### 8.6 Key statements and trust anchors

A verifier trusts the key of an attestation independently of the proof (8.5). So that it pins only a few
long-lived keys, the roaming network operator states its identity keys and its quorum in a **key statement**,
signed with identity keys of `minConsensus` of its holders (section 4.1), one of them for an RNO without a quorum,
and each holder certifies its own signing keys in a **certificate**, signed with one of its identity keys:

```json
{ "roamingNetworkId": "rn1", "roamingNetworkOperatorId": "DE*RNO",
  "identityKeys": [ { "@id": "…", "key": "…", "holder": "Alpha" }, { "@id": "…", "key": "…", "holder": "Beta" } ],
  "minConsensus": 2, "signedAt": "…", "validUntil": "…",
  "signatures": [ { "algorithm": "Ed25519", "keyId": "<@id>", "value": "<Base64>" }, … ] }
```

Its context is `https://open.charging.cloud/contexts/wwcp/roamingNetwork/keyStatement/v3`; it names no signing keys, so it changes only with the
identity keys or the quorum. The signature input of each signature is the canonical JSON of the statement without
`signatures`, with its `@context`, also where it is embedded in the operator, its `algorithm` and its `keyId`.
Every holder signs the same statement on its own and adds its signature to those of the others. Keys are written
as in section 4.1, in the order of their `@id`s, at least one identity key; timestamps as in section 5.4,
`validUntil` not before `signedAt`. Section 6 has an example.

A statement, and a certificate below, is read as strictly as the content of a roaming network (section 2), also where a
server or a proof gives it, so that what it shows is what was signed. A reader MUST refuse one naming a property not
shown here, also in a key (4.1) or in one of the `signatures`; one whose `roamingNetworkId` or
`roamingNetworkOperatorId` is no text, e.g. the number `1`, or has white space around it; and a statement whose
`identityKeys` name `usages`, which are of signing keys (4.1), or are not in the order of their `@id`s. A proof giving
such a statement or certificate is refused, whatever its other certificates are.

```json
{ "roamingNetworkOperatorId": "DE*RNO",
  "signingKey": { "@id": "…", "key": "…", "notAfter": "…", "holder": "Alpha", "usages": [ "party" ] },
  "signedAt": "…", "algorithm": "Ed25519", "keyId": "<@id of an identity key of Alpha>", "value": "<Base64>" }
```

A certificate has the context `https://open.charging.cloud/contexts/wwcp/roamingNetwork/signingKeyCertificate/v2`;
its signature input is its canonical JSON without `value`, with its `@context`, also where it is embedded. It
certifies the signing key with its validity, its holder and its usages, and is signed by an identity key of the
**same holder**, valid at `signedAt`: each holder certifies its own signing keys and renews them without the others
(4.1), as such a key gives its holder one voice only. It has no validity of its own beyond the one of the key; a key
is revoked by removing its certificate, and signs no change set into the head from then on, also not through an older
version (5.3). The certificates are the only place naming the signing keys of the RNO. A
certificate names the operator, not a roaming network: the signing keys of an operator are its own in every
network it operates, and a network trusts a certificate only as far as it trusts the identity key that signed it.
Section 6 has an example.

- **Content:** the roaming network operator embeds it as `keyStatement` and its certificates as
  `signingKeyCertificates`, properties of its own (section 4.1). A version MUST be refused unless the statement
  names this roaming network and this operator, only identity keys the operator names, as it names them, with
  their holders, its `minConsensus`, and is signed by identity keys of `minConsensus` holders valid at `signedAt`; and unless every certificate names this
  operator and is signed by one of its identity keys of the holder of the signing key, valid at `signedAt`, and no
  signing key is certified twice in different forms. Every signature by an identity key the operator names MUST be
  valid; one by another key, e.g. a key of the statement before that the operator names no longer, is passed over
  there and counts for nothing. Its validity in time is not checked there: a version keeps a statement that expired. So every
  proof of a charging station gives it with the operator, peers take it with the commits, and witnesses see
  it in the checkpoints: an operator stating other keys to some is a split view (10.2).
- **Verification:** a verifier trusts identity keys by their `@id`s and knows which of them one holder holds,
  e.g. as a trust anchor names them, one entry per holder. It checks that the statement the proof gives is signed
  by trusted ones of as many holders as the `minConsensus` it pinned and the one of the statement require, found
  among its `identityKeys` or those of the operator, each `@id` the thumbprint of its key (section 4.1), and refuses a
  proof whose operator names an identity key twice (section 2) or any `signingKeys` (section 4.1); a
  signature whose key is found among neither is passed over and counts for nothing; the
  holders counted as the verifier knows them, never as the statement names them. The statement MUST name the
  trusted keys it names as the verifier knows their holders: one `holder` for the keys of one holder, another
  for those of every other holder; else it is refused. The verifier checks that it is valid at the time it
  checks, `signedAt` ≤ time ≤ `validUntil`, and that it names the roaming network of the proof. The identity
  keys the statement names are trusted then as well, with the holders it names. An attestation of the proof
  counts when it is valid at the time the verifier checks (8.5) and its signing key is certified by a trusted
  identity key of its holder, is valid at the attestation's `signedAt` and at the time the verifier checks, so
  that a `signedAt` chosen before lets no key attest once it expired, and may sign for the `party`; it counts for
  the holder of that identity key as the
  verifier knows it, and is then trusted as 8.5 says. So no holder counts twice by naming a key of its own, or a
  signing key it certifies, as another's.
- **Succession:** a verifier trusting a statement MAY trust its `identityKeys` for later statements, with the
  holders it names, e.g. when the operator replaces an identity key before it expires: a later statement is
  checked against them as above.
- **Succession over several statements:** the holders and the quorum of an RNO change over time (4.1), and a
  single later statement is then not signed by enough holders an older trust anchor knows: two decide, and it knows
  one. A verifier MAY follow the key statements of the RNO one after the other, the oldest first, as a server
  gives them. It passes over those before the first one it verifies as above, e.g. those older than its trust
  anchor. Every statement after that one MUST name the same roaming network and operator, both compared without case
  (section 2), so that one of `RN1` follows one of `rn1`, MUST be signed not before
  the one before it and while that one was valid (`signedAt` of the one before ≤ its `signedAt` ≤ `validUntil` of the one
  before), MUST be signed by identity keys the one before names, of as many of the holders that one names as the
  `minConsensus` of that one requires, and MUST be signed by its own identity keys of as many holders as its own
  `minConsensus` requires; the signing keys are found among its own identity keys and those of the one before. A
  statement MAY so carry signatures of identity keys of the one before that it names no longer - of a holder that
  leaves, of a key replaced by one of another holder - which lead from the one before to it. So the
  quorum before decides who holds the keys after it, as it signs the change set stating them (4.1), and every holder
  a statement counts for its own quorum signed it. The last statement MUST be valid at the time the verifier checks,
  and its identity keys are trusted then, with the holders it names. A statement that does not follow the one before
  ends the succession: the verifier MUST then trust none of the statements given, and needs a newer trust anchor. Before
  compacting away older commits (10.6) or starting a next epoch (11.4), a server folds every distinct `keyStatement`
  along the canonical line into its durable `retainedKeyStatements` list (carried in snapshot `"keyStatements"` when
  non-empty), and `GET ~/RNs/{RN_Id}/keyStatements` merges `keyStatements` across closed and active epochs so that a
  verifier's pinned trust anchor stays bridgeable across compactions and epoch transitions; only a server started from a
  snapshot that carried no prior `keyStatements` begins with the oldest one it received, and of many the latest
  (`DefaultMaxKeyStatements = 100`) are returned unless `?maxCount=` requests more. The statements say who held the keys
  one after the other, not that the last of them is the one of today: a server leaving out the latest ones gives a
  succession that verifies, to keys that held once, and what those keys attest counts for a verifier following it as for
  one that never left its old trust anchor. A key that expired or was removed since still verifies the statement it
  signed while it held.
- **Trust anchor:** what a verifier pins of a roaming network, e.g. from a QR code on the website or in the
  documents of the roaming network operator:

  ```json
  { "@id": "rn1", "@context": "https://open.charging.cloud/contexts/wwcp/roamingNetwork/trustAnchor/v2",
    "urls": [ "https://hub.example/poi/RNs/rn1", "https://mirror.example/poi/RNs/rn1" ],
    "keys": [ "<@id>", [ "<@id>", "<@id>" ], "<@id>" ],
    "name": { "en": "…" }, "description": { "en": "…" }, "minConsensus": 2 }
  ```

  the roaming network and its `urls`, below each of which its proofs are served (`…/CSs/{CS_Id}/proof`), at least one,
  each once, all of the same roaming network, the one of the `@id`, the preferred one first: a verifier tries the next
  when one does not answer, e.g. a server down or under attack; the proofs are signed, so none of the servers is
  trusted. Each URL is written with `http://` or `https://`, a host and, if any, a port from 1 to 65535 without
  leading zeros. The host is a host name of letters, digits and hyphens [RFC 1123], none of its labels empty, with or
  without a dot at its end, an IPv4 address, or an IPv6 address in brackets without a zone. An IPv4 address is written
  as four decimal numbers from 0 to 255 without leading zeros, also at the end of an IPv6 address, e.g.
  `[::ffff:192.0.2.1]`, and a host whose last label, a dot at its end left out, is a number, decimal or hexadecimal
  after `0x`, or `0x` alone, is an IPv4 address or none: of `192.0.2.010` some ask `192.0.2.8`, and others look up a
  name. The host MUST be written in ASCII and not percent-encoded, an internationalized one in
  Punycode, e.g. `xn--bcher-kva.example` for `bücher.example`. A URL MUST NOT name user information, also not an empty
  one: `https://hub.example@evil.example/RNs/rn1` asks `evil.example`, and whoever reads it takes `hub.example` for
  the server asked. It MUST NOT contain white space, control characters or a `\`; in a path they are percent-encoded.
  White space is here what has the Unicode property `White_Space`, and U+FEFF; control characters are U+0000 to U+001F
  and U+007F to U+009F. A trust anchor naming another URL MUST be refused, so that every verifier asks the same host.
  The roaming network is the last segment of the path of a URL, a slash at its end left out, without its
  percent-encoding; where an escape is broken or no UTF-8, the URL is none of a roaming network. The `@id` and the
  roaming networks of the URLs are compared as written, not without case and not trimmed: `RN1` beside `rn1` is
  refused. Then as `keys` the `@id`s of the identity keys of its operator, 64 lowercase hexadecimal digits each, one
  entry per holder: the `@id` of its key, or, where it holds several, e.g. an old and a new one, the array of their
  `@id`s in their order; each `@id` once, the holders in the order of their first `@id`s. A verifier takes each entry
  as a holder of its own, so the RNO groups the keys as its key statement names their holders. Then its
  `minConsensus`, unless 1, at most as many as holders; to show, its `name` and `description`. Only the `@id`s, which
  of them one holder holds, and the `minConsensus` are trusted: not one key, which would let its holder vouch for the
  network alone; the keys come with every proof. The texts to show are those of a verified proof: the name and
  description of the roaming network and the name of its operator are part of its root, which the attestations cover.
  A verifier SHOULD show those, and SHOULD warn where a text of the trust anchor differs from the one of the proof in
  its language, e.g. of a QR code naming the network otherwise. The QR code holds `WWCP/TA-2:` and the Base45 [RFC
  9285] of its deterministic CBOR, the keys and values of the JSON, the `@id`s as their 32 bytes, all of the
  alphanumeric mode of QR codes, and is refused where its CBOR is not deterministic: a trust anchor has one. The
  `@id`, and each text of `name` and `description`, is a text in either form. A reader takes the URI
  `https://hub.example/poi/RNs/rn1?keys=<@id>,<@id>;<@id>,<@id>&minConsensus=2&alsoAt=https%3A%2F%2Fmirror.example%2Fpoi%2FRNs%2Frn1`
  as well, the holders separated by `,`, the keys of one holder by `;`, the preferred URL with each further one
  escaped as an `alsoAt`. A QR code is as trustworthy as the place it is found: one stuck on a charging station may be
  anybody's.
- POI_API serves the key statement of the operator of the head as `GET ~/RNs/{RN_Id}/keyStatement`, its key
  statements one after the other as `GET ~/RNs/{RN_Id}/keyStatements`, `{keyStatements: […]}`, the oldest its
  history knows of first, the one of the head last, each once, at most the latest 100: the one the first commit
  changing it found, those the commits the head follows stated since, and the one of the head; and its
  trust anchor as `GET ~/RNs/{RN_Id}/trustAnchor`, `{roamingNetworkId, identityKeyIds, minConsensus, uri, qrCode,
  trustAnchor}`, the URIs as the request names the roaming network, with the name and description of the network,
  the URL of the request first, then the other `urls` the roaming network names (section 2). Candidate key statements
  waiting for the signatures of a quorum are collected and exchanged across servers at `~/history/keyStatements/pending`
  (section 4.2).

### 8.7 Cost (informative)

- **Writing:** a version calculates its tree once, when its ETags are calculated. Entities are
  immutable and shared by the versions that did not change them, and keep their digests: a version
  hashes only the entities that are new in it and the paths from them to the root, e.g. for one changed
  EVSE of one of 50 operators of 1,000 EVSEs each some milliseconds instead of a second for all of them.
  Within its charging station operator, a change reads again only the charging pools it changes: the
  others are kept as they are, with their charging stations, EVSEs and effective members (section 9),
  so also one changed EVSE of one operator of 50,000 EVSEs costs some milliseconds. An effective member
  is calculated again where a template it takes changed: a commit changing a template 100,000 members
  name changes all of them. The `json` and `cbor` ETags are made the same way: canonical JSON and
  deterministic CBOR are made of the representations of the children, so the roaming network, its
  parties and charging pools keep their contents as the pieces between their child arrays and the
  contents of their children, a charging station its content with its EVSEs. A version writes the
  contents of the entities that are new in it and hashes the others as they are kept, e.g. for one
  changed EVSE of one operator of 50,000 EVSEs (7.7 MB of JSON, 6.6 MB of CBOR) some tens of milliseconds
  instead of 0.8 seconds, keeping some 17 MiB. What a commit then costs is mostly applying its changes.
- **Serving:** a proof is calculated from the tree of the head, made of the digests and the skeletons
  the network and its parties keep: a pool and its stations are calculated again, the audit paths from
  the digests.
- **Verifying:** some 50 to 100 hash calculations and one signature verification per attestation,
  milliseconds on a phone.

### 8.8 Open points

1. **Public keys of energy meters (resolved in section 14.1):** an energy meter or measurement-signing charging station
   names its `signatureMethods` and its
   `publicKeys` (`{@id, key, certificateChain?}`, the DER encoded SubjectPublicKeyInfo, identified by its SHA-256), see
   [docs/EnergyMeter.md](docs/EnergyMeter.md#publickeys). A station proof carries `certificateChain` on each key under
   the RNO quorum attestation without embedding separate X.509 CA roots on manufacturer entities; callers requiring
   independent manufacturer or metrology PKI anchoring pin `trustedCertificates` locally (14.1, 14.2).
2. **Trust lists (resolved in section 13.4):** an app pins the identity keys of a roaming network operator by scanning its trust
   anchor (8.6), or imports selected roaming-network trust anchors and independent witnesses after reviewing a curator-signed
   trust and witness discovery list (`trustList/v1`, section 13.4), e.g. published by an association or a national access point.
3. **Effective `lastChange` floors (resolved in sections 8.1 and 9.2):** a history maintains monotonic
   `effectiveLastChanges` (`effectiveLastChange/v1`, `{ "entityType", "entityId", "lastChange" }`, ordered by
   `(entityType, entityId)` ordinal across `EVSE`, `ChargingStation`, `ChargingPool` and `ParkingSpace`) across
   change sets, moved members, three-way merges and snapshots (`effectiveLastChanges`), while the stateless
   `effectiveTree` ETag uses the content-only timestamp of 8.1 so proofs verify without commit history.
4. **Runtime (resolved for prices and operational status in sections 12 and 12.6):** admin status, status, energy status
   and price status are not content. Unsigned runtime status pushes stay unchanged for low-latency live map views; where
   third-party evidence is required, `priceStatements` (section 12) prove runtime prices and optional CPO-signed
   `statusStatements` (sections 12.6 and 14.11) prove operational availability and reservations. Signed `energyStatus`
   statements remain open.
5. **Proofs of absence (resolved in sections 8.4 and 14.12):** in any `proof/v1` of the ordinal-sorted `effectiveTree`,
   an omitted child array (`@size == 0`), a complete array lacking `targetId`, or bounding leaves (`@index == 0`,
   `@index == @size − 1`, or adjacent `i` and `i + 1`) prove that an entity or removed member is absent, either at the
   target child array or at an absent ancestor along its path (14.12).
6. **Stored content:** a tree over the content as given (section 2) would prove stored entities, e.g.
   for preconditions and owners, the same way. The station proof does not need it.
7. **CBOR skeletons:** whether the tree also hashes deterministic CBOR skeletons, for clients that read
   CBOR only.
8. **Offers:** a station proof gives no charging tariff offers; an offer proof (8.4, 14.7) proves the offers of
   the EVSE's operator and of an optional e-mobility provider.
9. **Key statements kept (resolved in sections 8.6, 10.6 and 11.4):** before dropping commits on compaction (10.6) and
   when starting a next epoch (11.4), a history retains every distinct `keyStatement` of the canonical line in
   `retainedKeyStatements` (serialized as optional `"keyStatements"` in snapshots when non-empty) and `POI_API` merges
   `keyStatements` across closed and active epochs on `GET ~/RNs/{RN_Id}/keyStatements`; compact cross-signed
   delegations remain available in section 13.3.


## 9. Templates, groups and offers

Many entities share what they are, e.g. the current types, the power and the connectors of a thousand
EVSEs of one type: **templates** give it once, and the members naming them take it at runtime. Some sets
of entities follow from no property, e.g. the charging pools along a motorway: **groups** name them and
give them nothing. **Charging tariff offers** announce prices for a time at the members of groups.

### 9.1 Templates

A template is a set of properties for the members of one level. There is a kind of template for every
kind of group, and a type of template identification for every type of group identification:

| Template | Embedded in, as | Identification | Named by |
|---|---|---|---|
| EVSE template | charging station operator, `EVSETemplates` | `EVSETemplate_Id`, `{operatorId}*ET{suffix}` | EVSEs of the operator |
| charging station template | charging station operator, `chargingStationTemplates` | `ChargingStationTemplate_Id`, `{operatorId}*ST{suffix}` | charging stations of the operator |
| charging pool template | charging station operator, `chargingPoolTemplates` | `ChargingPoolTemplate_Id`, `{operatorId}*PT{suffix}` | charging pools of the operator |
| charging tariff template | charging station operator, `chargingTariffTemplates` | `ChargingTariffTemplate_Id`, `{operatorId}*TT{suffix}` | charging tariffs of the operator |
| parking space template | parking operator, `parkingSpaceTemplates` | `ParkingSpaceTemplate_Id`, free text, unique in the roaming network | parking spaces of the parking operator |
| energy meter template | charging station operator or grid operator, `energyMeterTemplates` | `EnergyMeterTemplate_Id`, free text, unique in the roaming network | energy meters of the operator's pools, stations and EVSEs, or of the grid operator's grid connection points |

A suffix is up to 50 characters, a letter, digit or `_` first, then also `* - . € $`. Identifications
are compared without case.

- **Content:** `@id`, `name`, `description`, `dataSource`, `created`, `lastChange`, `customData`, and
  any property of its members but their identification, name, description, data source, custom data,
  `templateIds`, what they embed (charging stations, EVSEs) and their energy meters. Neither the
  charging tariffs of an EVSE, in whose place EVSE, charging station and charging pool templates name a
  `chargingTariffId` of their own (9.2), nor the APDS reference of a parking space, nor what belongs to
  the single energy meter, its serial number and its public keys. A charging tariff template gives any
  property of a charging tariff but those above. A template names no members and has no runtime status.
- **Owner** (section 4.1): the party embedding it.
- **`templateIds`** of a member: the templates it takes, of its level, embedded in its owner; for an
  energy meter in the owner of what embeds it, for an energy meter of a grid connection point in its
  grid operator. Each at most once, **in the order the member gives**: unlike every other array of
  identifications, its order is content, and an implementation MUST keep it. A member MUST NOT name a
  template that does not exist; a template a member names can not be removed.

### 9.2 Effective members

An effective member takes, of every property a template may give:

- a single value: its own, else the one of the first of its templates giving one;
- an array: its own united with those of all its templates; of elements with the same key (brands,
  charging connectors and data licenses of the same identification, authentication modes of the same
  type, images of the same URL) its own, else the one of the first template giving it. The current
  types and charging modes of an EVSE are taken as single values;
- the `elements` of a charging tariff: its own, else those of the first of its templates giving
  them, as a whole. A charging tariff MUST have a `currency` and `elements` as it is at runtime, not
  necessarily as it is given;
- the charging tariffs of an EVSE: its own; without any, the `chargingTariffId` of the first of its
  templates giving one, else of the first template of its charging station giving one, else of the
  first template of its charging pool giving one.

An effective charging station has the effective EVSEs, an effective charging pool the effective
charging stations, and every effective member its effective energy meters. Charging tariffs are
effective as well: publishers publish them so, and proofs (8.4) give them so. An effective member keeps
its `templateIds`, so that it tells where its values may come from.

Templates never disagree: their order decides. A version is invalid where a member names a template
that does not exist, or where its templates make an effective member invalid, e.g. a charging station
with a `maxPower` above the one of its effective EVSEs together. Both are checked per member; a change
of a template for the members naming it.

The **`lastChange`** of an effective member is the latest of its own, those of the templates it names,
those of what it embeds (8.1) and, in a server's history, its **effective `lastChange` floor**. Without a floor,
dropping a template whose `lastChange` was later than the member's own, moving an `EVSE` or `ChargingStation`
(`Remove` + `Add`) to a parent with different templates, or merging two branches could make an effective member's
`lastChange` move backwards or change its effective properties without advancing `lastChange`:

- **Candidate comparison (`StampChangedEffective`):** when a version `V` is produced from a parent version `P`
  (and for a three-way merge against both `P_left` and `P_right`, one after the other, keeping the later floor of
  each), each `ChargingStationOperator` checks its `EVSE`s, `ChargingStation`s and `ChargingPool`s (and each
  `ParkingOperator` its `ParkingSpace`s) that carried a floor in `P`, were moved from `P` (`TakeMovedFrom`), or
  reference a template (directly, on an embedded energy meter, or on an `EVSE`'s station or pool) that changed
  between `P` and `V` or whose `templateIds` list changed on the station or pool:
  - comparing the effective member in `V` and in `P` without `lastChange` (and without embedded `EVSEs` on a
    `ChargingStation` or `chargingStations` on a `ChargingPool`), if they differ, the member's floor is raised to at
    least the operator's `lastChange` in `V`;
  - otherwise, if the effective member's `lastChange` in `V` would be earlier than in `P`, its floor is raised to at
    least its effective `lastChange` in `P`.
- **Snapshot representation:** active floors are serialized on snapshots as optional `"effectiveLastChanges"`, ordered
  by `(entityType, entityId)` ordinal, each entry `{ "entityType", "entityId", "lastChange" }` (`entityType` one of
  `"EVSE"`, `"ChargingStation"`, `"ChargingPool"`, `"ParkingSpace"`, standalone `@context`
  `"https://open.charging.cloud/contexts/wwcp/roamingNetwork/effectiveLastChange/v1"`). The `effectiveTree` ETag (8.1)
  omits floors so that a version's Merkle root depends on the version's content alone.

**Cost** (informative): what a member takes follows from the member and the few templates it names.
Templates have no member lists, are small and few, and a client keeps them by their ETags. A change of
a template changes every member naming it: publishers publish them again, and the effective tree (8.7)
hashes them again. Giving 10,000 EVSEs a template changes 10,000 EVSEs.

### 9.3 Groups

A group names members and gives them nothing: no effective member depends on a group, and a change of
a group changes neither a member, nor its ETag, nor its effective content. Besides `@id`, `name`,
`description`, `dataSource`, `created`, `lastChange` and `customData` it has its members, and a runtime
status, set manually or calculated from the status of its members. Groups may overlap.

| Group | Embedded in, as | Identification | Members |
|---|---|---|---|
| EVSE group | charging station operator or e-mobility provider, `EVSEGroups` | `EVSEGroup_Id`, `{partyId}*EG{suffix}` | `EVSEIds` |
| charging station group | charging station operator or e-mobility provider, `chargingStationGroups` | `ChargingStationGroup_Id`, `{partyId}*SG{suffix}` | `chargingStationIds` |
| charging pool group | charging station operator or e-mobility provider, `chargingPoolGroups` | `ChargingPoolGroup_Id`, `{partyId}*PG{suffix}` | `chargingPoolIds` |
| charging tariff group | charging station operator, `chargingTariffGroups` | `ChargingTariffGroup_Id`, `{operatorId}*TG{suffix}` | `chargingTariffIds` |
| parking space group | parking operator, `parkingSpaceGroups` | `ParkingSpaceGroup_Id`, free text | `parkingSpaceIds` |
| energy meter group | charging station operator or grid operator, `energyMeterGroups` | `EnergyMeterGroup_Id`, free text | `energyMeterIds` |

`{partyId}` is the identification of the party embedding it. The identification of a group is unique in
the roaming network, so that a provider's group and an operator's group of the same identification can
not both exist in a version; within a change set they may, until it is applied, and section 4.1 says who owns a change
of such an identification. A group belongs to the party embedding it. A group of an operator names members of its
own, of a parking operator its parking spaces, of a grid operator the energy meters of its grid
connection points; a group of an e-mobility provider names members of any operator of the network, e.g.
for its offers, by weak references (9.4).

Groups are for sets that do not follow from properties, e.g. the charging pools along a motorway, of a
funding programme or of a partner network, or those of an offer. A selection by properties, e.g. EVSEs
with direct current and at least 150 kW, is a query (POI_API), not a group.

### 9.4 Charging tariff offers

A **charging tariff offer** announces another price for a time at the EVSEs of groups or of operators:
e.g. a promotion of a charging station operator at its EVSEs, or the price an e-mobility provider gives
its customers at the EVSEs of many operators. Which EVSEs, is a business decision that does not follow
from their properties: groups name them, and the offer names the groups. Neither the groups nor the
EVSEs change; no effective member takes an offer.

| | |
|---|---|
| Embedded in, as | a charging station operator or an e-mobility provider, `chargingTariffOffers` |
| Identification | `ChargingTariffOffer_Id`, free text, compared without case, unique in the roaming network |
| Owner | the party embedding it (section 4.1), the parent of an `Add` |

Its content is `@id`, `name`, `description`, `dataSource`, `created`, `lastChange`, `customData`, and:

- **What**, exactly one of: `chargingTariff`, a price of its own, as a charging tariff writes it,
  without its identification, `tariffType`, validity and timestamps; or `discount`,
  `{"percent": <decimal above 0, at most 100>, "dimensions": [ … ]}`, which reduces a price by the
  percentage: the price components of the dimensions named (`ChargingDimensionTypes`), or, without
  `dimensions`, all of them and its `minPrice` and `maxPrice`.
- **Where**, at least one of: `EVSEGroupIds`, `chargingStationGroupIds` and `chargingPoolGroupIds`;
  `chargingStationOperatorIds`, all EVSEs of these operators. An operator's offer names groups of its own
  and no operator but itself; a provider's offer groups of its own or of any operator, and any operator.
  An EVSE is **covered** where it, its charging station or its charging pool is a member of one of these
  groups, or where its operator is named.
- **When:** `notBefore` and `notAfter`, both inclusive, as of keys (section 4.1); absent, always since
  and for good. `openingTimes`, as a charging pool writes them, e.g. every day from 18:00 to 06:00;
  absent, at any time. Their regular openings are local times of the time zone of the EVSE's charging
  pool as it is at runtime (`timeZone`, below), UTC where it has none; their exceptional openings and closings
  are periods of absolute time: an exceptional closing closes, else an exceptional opening opens, else
  the regular openings apply. An offer applies to the part of a session within these times, as the
  restrictions of a tariff element do: a session from 17:30 to 19:00 takes an offer opening at 18:00
  from 18:00 on.
- **For which sessions:** `maxSessionsPerContract`, how often one contract, or ad hoc one means of
  payment, takes it; of an operator's offer also `sessions`, `adHoc` (paid without a contract) or
  `contract`, both when absent, and `eMobilityProviderIds`, only for contracts of these providers. A
  provider's offer is for sessions with its own contracts.

**What it changes.** An operator's offer changes the operator's price: at a covered EVSE, the regular
tariffs (its effective `chargingTariffIds`, 9.2) for the sessions it names (of the `tariffType`
`AD_HOC_PAYMENT` for ad hoc sessions, of any other type for sessions with a contract, without a type for
both) are replaced by its tariff, or reduced by its discount. A provider's offer changes the price its
customers pay at a covered EVSE: its tariff, or their usual price reduced, which the provider knows and
the roaming network does not. It needs no signature of the operator, as it changes nothing of the
operator's. An operator's offer and a provider's offer at the same EVSE are prices of two parties and
do not overlap. An offer applies while it is `active` (below) and within its times. Whether a session
meets its conditions, e.g. is the first of its contract, its owner decides when the session starts, and
the charge detail record tells the price: the roaming network announces offers, it does not enforce
them.

**No overlap.** Two offers of one owner overlap where they cover the same EVSE, for sessions both apply
to (ad hoc, or with a contract of a provider both name, or one of them names none), at times both apply
in, by their `notBefore`, `notAfter` and `openingTimes` in the time zone of that EVSE, exceptional
openings and closings included. A version where two offers of an operator
overlap is invalid: they and what they cover are its own data, checked per EVSE. A change set of a
provider MUST NOT make two of its offers overlap; where they come to overlap by the changes of others,
e.g. an operator adding an EVSE to a group both name, the one with the later `notBefore` applies, of the
same `notBefore` the one with the ordinal lower identification.

**Time zones.** The `timeZone` of a charging pool or of a charging pool template is a time zone of the IANA
time zone database of one of its regions (`Africa`, `America`, `Antarctica`, `Arctic`, `Asia`, `Atlantic`,
`Australia`, `Europe`, `Indian`, `Pacific`), as the database writes it: e.g. `Europe/Berlin`, also an older
name it keeps for one, e.g. `Asia/Calcutta`. No name of another system (`W. Europe Standard Time`), none
without a region (`CET`, `UTC`, `Etc/GMT-1`, `US/Eastern`), none in another case (`europe/berlin`). A
reader refuses a version a charging pool or template of which names another, or one its time zone database
does not know, rather than taking it as UTC: two readers would else find different offers overlapping, or
price one session differently. The local times of a time zone are those the reader's database gives;
databases of different age may know different names (`America/Ciudad_Juarez` since 2022) and rules (a
country leaving daylight saving time), so that readers may read a version naming such a time zone
differently, until they update their databases (9.5).

**Which offers apply.** At an EVSE at a time, the offers apply that cover it, are `active` then and whose
opening times are open then: of its operator all of them, which are for different sessions; of a
provider the one that applies in place of its others by the rule above. POI_API lists them below an
EVSE, charging station or charging pool with `?applicable=true`, at another time than now with `&at=`.

**References across owners are weak.** A provider's groups and offers name members, groups and
operators of others without asking them. A member, group or operator that does not exist (any more) is
left out, and its owner removes it without the provider. References within one owner are strong: a
member or group an operator's group or offer names can not be removed. A change set is checked for them
after its last change, not after each change, and so for the offers of an operator not overlapping: it
can remove a charging station and add it to another pool of its operator, its groups naming it and its
EVSEs throughout.

- **Runtime status** (not content): `planned` before its `notBefore`, `active`, `expired` after its
  `notAfter`, unless its owner sets `exhausted` before, e.g. when its budget is used up. It becomes
  `active` and `expired` without being set: a server tells of these changes at their times as of every
  other status, so that subscribers and peers learn of them; an offer new in a version is told by it.
- **Effective content:** offers are content, child arrays of their owners (8.2), proved by an offer proof
  (8.4, 14.7); they change no effective member, and a station proof gives none.
- **Publishers** (informative): OCPI knows no offers. An operator's active offer without
  `maxSessionsPerContract` can be published as tariffs taking the place of the regular ones while it is
  valid (to the providers it names, where it names some), a discount as the regular tariff with the
  reduced prices, and its regular opening times as restrictions of their elements; one with
  `maxSessionsPerContract` only as text, as a tariff would show its price also to drivers who no longer
  get it. A provider's offers are no tariffs of an operator; POI_API serves them.

### 9.5 Open points

1. **Templates of others:** e.g. the templates of a charging station manufacturer for its models,
   named by charging stations of many operators. A member takes them by naming them, but their owner
   would then change what the member takes, unless the member names them with their ETag.
2. **Runtime exhaustion of offers:** an offer proof (8.4, 14.7) proves the offers in the content and which of
   them cover and apply by their times at an EVSE; whether an owner set an offer `exhausted` early at runtime
   (9.4) is status, not content (8.8, point 4).
3. **Groups of other parties:** grid operators, parking operators or a funding authority, which is no
   party of the network yet, might collect EVSEs of operators as providers do (9.3).
4. **Removing what a template gives:** arrays are united; a member can not drop a connector or a brand
   its templates give, only stop naming the template.
5. **Templates naming templates:** not proposed. The list of a member is flat, so the member tells
   everything it takes; an order of several templates many members share is repeated in each.
6. **A tree over the stored content** (8.8, point 6): a proof could give the stored member and the
   templates it names in place of the effective member. A change of a template would then hash
   `O(log n)` in place of every member naming it, but a verifier would need the rules of 9.2.
7. **The age of the time zone database** (9.4): a roaming network could name the version of the IANA
   time zone database its readers have at least, so that they know the same names and rules; a reader
   has the one of its platform, e.g. .NET on Windows the one of Windows.


## 10. Checkpoints

A **checkpoint** is a signed statement that a commit, and every commit it follows, is part of the
history of a roaming network. Checkpoints form one line per roaming network and epoch (section 11),
each naming the one before it, while the commits form a graph (section 5). They serve three purposes:

- **Witnessed evidence:** independent third parties, **witnesses**, sign a checkpoint only after they
  checked it against their own copy of the history. Whoever kept a proof of a charging station and
  its tariffs (8.4) for an attested commit (8.5) shows months later, e.g. disputing an invoice, that
  this commit is part of the history the witnesses saw, without asking the server that made it.
  Charging tariffs as content change slowly, so witnesses have the time between two checkpoints.
- **Starting points:** a server or client that joins starts from the version of the latest
  checkpoint and takes the commits since, instead of all commits since the genesis.
- **Compaction:** a history drops older commits only before the commit of a checkpoint (10.6).

A checkpoint is not a version of its own and changes nothing: the content, the commits and their
identifications are as without it.

### 10.1 Representation and identification

```json
{ "@id": "<checkpoint id>", "roamingNetworkId": "rn1", "epoch": 1, "sequence": 42,
  "previousId": "<id of checkpoint 41>", "commitId": "<commit id>", "revision": 4711,
  "eTags": [ <the ETags of the version of the commit> ],
  "commits": { "@merkleRoot": "<hex>", "@size": 118 },
  "priceStatements": { "@merkleRoot": "<hex>", "@size": 2400 },
  "createdAt": "2026-10-19T12:00:00.000Z",
  "signatures": [ … ] }
```

- **epoch:** the epoch of the checkpoint (section 11), named by every checkpoint, 1 in the first epoch as
  well, unlike a commit (5.1); a checkpoint without it is refused.
- **sequence:** 0 for the first checkpoint of an epoch, one more for every next one; `previousId` names
  the one before and is absent for sequence 0.
- **commitId, revision, eTags:** the commit, its revision and the ETags of its version, as in the commit.
- **commits:** the Merkle tree hash (8.2, RFC 9162) of the **commits of the checkpoint**: the commit
  itself and every commit it follows, that neither the commit of the previous checkpoint is nor
  follows; for sequence 0 every commit since the genesis. In ascending order of their revisions, among
  equal revisions in the ordinal order of their identifications. A leaf is the UTF-8 encoded canonical
  JSON of `{"commitId": "…", "eTags": [ … ], "revision": …}`, so that a proof of one commit (10.4) binds
  its ETags as well. `@size` is their number.
- **priceStatements:** optional, the tree of the price statements the server took since the previous
  checkpoint (section 12.3); absent when it names none.
- **statusStatements:** optional, the tree of the operational status statements the server took since the previous
  checkpoint (section 12.6); absent when it names none.
- **final, next:** the final checkpoint of an epoch is `"final": true` and names the next epoch (11.2).
- **previous:** the first checkpoint of an epoch after the first one names the final checkpoint of the
  one before (11.3).
- **createdAt:** when it was made, written as in section 5.4.

The checkpoint identification is the digest, with the identification hash of its epoch (11.1), SHA-256 in
the first one, of the canonical JSON of the checkpoint without `@id` and without `signatures`, with its
`"@context": "https://open.charging.cloud/contexts/wwcp/roamingNetwork/checkpoint/v1"`, in lowercase hexadecimal digits; so are its trees. A reader MUST calculate it and refuse the checkpoint when it differs from `@id`. The CBOR
representation has the keys and values of the JSON one; ETags are written in hex (section 3.1).

A server MUST refuse a checkpoint unless it has its commit and all commits of the checkpoint, the
commit follows the commit of the previous checkpoint (or is it, which then is no new checkpoint and is
refused), `revision` and `eTags` are those of the commit, `commits` is the tree of the commits of the
checkpoint, and `previousId` names the latest checkpoint it holds of this epoch with `sequence` one less.
The price statements a checkpoint names are checked when they are given along with it (12.3).
A server that holds no checkpoint yet, e.g. one started from a snapshot, takes as its first one a checkpoint
of a commit it holds, without the commits before its root; its signatures carry it.

### 10.2 Signatures

A checkpoint is signed as a commit is (section 5.4), with the context
`https://open.charging.cloud/contexts/wwcp/roamingNetwork/checkpointSignature/v1` and the checkpoint, with its `@context` and `@id` and without its
signatures, as `"checkpoint"` in place of `"commit"`:

```json
{ "@context": "https://open.charging.cloud/contexts/wwcp/roamingNetwork/checkpointSignature/v1", "algorithm": "…", "keyId": "…",
  "role": "…", "signer": "…", "signedAt": "…",
  "checkpoint": <the checkpoint without its signatures> }
```

- **roamingNetworkOperator:** the RNO makes the checkpoints of its roaming network and signs them first,
  with one of its signing keys (section 4.1).
- **witness:** an independent third party, e.g. an association of operators, a calibration authority or
  another roaming network operator. A witness signs a checkpoint only after it refused nothing of 10.1
  in its own history, which it took commit by commit, each checked as section 5.2 says, and, when the
  checkpoint names price statements, after it checked them (12.3). A witness MUST
  NOT sign two different checkpoints of the same roaming network, epoch and `sequence`: that is what
  makes a split view, one history shown to some and another one to others, visible. So it keeps what it
  signed beyond its history, across restarts, histories started anew from a snapshot and epochs (its
  journal: roaming network, epoch, `sequence` and `@id` of every checkpoint it signed, kept before the
  signature is given), and signs a checkpoint only
  - when its commits were taken one by one: not the first checkpoint of a history started from a snapshot
    (10.5), whose commits that history does not hold;
  - when its history holds the checkpoint it signed last of the epoch: one per `sequence`, each naming the
    one before, the new one is then of the line it signed;
  - in an epoch after the first one, when it signed the final checkpoint of the epoch before, only where
    the epoch starts from that one (11.3).
- Signatures may be added later, as to commits: `signCheckpoint` over the WebSocket or
  `POST …/history/checkpoints/{checkpointId}/signatures`; they do not change the identification. One that does not
  verify is not added and keeps no other from being added; adding none that verifies is refused.

A verifier decides which signatures it requires, e.g. the RNO's and two of the witnesses it trusts.
Witness keys are trusted independently of the network, as attestation keys are (8.5).

A server takes a checkpoint with the signatures that verify there, one of each key and role (5.4), by keys it trusts
for their roles, as a verifier counts them. A signature that does not verify, invalid or by a key not trusted there, is
left out and refuses nothing: so nobody blocks a checkpoint by adding a signature, and a witness one server trusts and
another one does not keeps no checkpoint from the other one. A server MUST refuse a checkpoint not signed in the roles
it requires by signatures it takes, or with a signature in an algorithm its epoch does not accept (11.3). What it holds
and passes on carries the signatures it verified only.

### 10.3 Intervals (informative)

A server of the RNO makes a checkpoint when there are new commits (or new price statements) and the last one is older
than an interval, e.g. one hour, and SHOULD make one of a commit that all active tips follow, so that a joining server
starts without open branches. In an RNO with a quorum, the other holders verify the checkpoint against their own
histories and add their `roamingNetworkOperator` signatures (`signCheckpoint`, 10.2) so joining servers can anchor on
it (10.5). Independent witness services sign checkpoints within the interval, backed by their persistent witness
journal (10.2), and MAY also issue pre-session `PricePublicationReceipt`s (14.6) after independently verifying the
publicly served station proof and CPO-signed price statement. Attestations (8.5) stay the fresh, short-lived statements
of the current head; checkpoints are the lasting ones.

### 10.4 Proofs of commits

A proof that a commit is part of a checkpoint is its leaf with its audit path (RFC 9162, section 2.1.3):

```json
{ "checkpointId": "<checkpoint id>",
  "leaf": { "commitId": "…", "eTags": [ … ], "revision": 4711 },
  "@index": 17, "@size": 118, "@auditPath": [ "<hex>", … ] }
```

The verifier calculates the root from the leaf, `@index`, `@size` and the audit path, and MUST refuse
the proof unless it is the `commits` root of the checkpoint, and that checkpoint carries the signatures
it requires. With the proof of a charging station (8.4) against an attestation of `commitId`, whose
`eTag` MUST be one of the leaf's `eTags`, the station, its EVSEs and the tariffs they take are then
witnessed as part of the history. Without an attestation, the root of the station proof MUST be the leaf's `effectiveTree` ETag
of the hash algorithm of the proof. POI_API serves it as
`GET ~/RNs/{RN_Id}/history/checkpoints/{checkpointId}/commits/{commitId}/proof`, and
`GET ~/RNs/{RN_Id}/history/commits/{commitId}/proof` for the first checkpoint whose commits include it.

### 10.5 Joining from a checkpoint

A server or client that has no history takes the latest checkpoint carrying the signatures it requires,
the version of its commit (`GET ~/RNs/{RN_Id}/history/checkpoints/{checkpointId}/snapshot`), checks the
version against the checkpoint's `eTags`, and then the commits since, as from a snapshot of the head.

- **The snapshot of a checkpoint** is `{commit, roamingNetwork, effectiveLastChanges?, checkpoint}`, also
  `checkpointSnapshot {checkpointId}` over the WebSocket, without runtime status: the version is not the
  head. A joining server MUST refuse it unless the checkpoint is signed in the roles it requires by signatures
  that verify there, the others left out (10.2), `commit` is the commit of the checkpoint with its `revision` and `eTags`, and the version
  leads to them (section 3).
- **Which checkpoint:** the latest one, or, when it does not carry the signatures required yet, e.g. of
  witnesses, the latest one before that does. Without one, the server starts from the head.
- **Afterwards:** the checkpoint is the first of its line (10.1), not signed by a witness joining so (10.2), the price statements it names are checked
  when they come along with it (12.3), the commits since are taken as they come (5.2), and the runtime
  status is the one of the head of the other server.
- **Anchored:** a server or client takes a history of another server, from a checkpoint or from a snapshot of the head,
  only anchored in the trust anchor of the roaming network (8.6); without one it MUST NOT take any (fail closed). The keys
  of the operator a version names are public and prove nothing: whoever forged the version names them as well. The
  checkpoint it joins from MUST be signed in the role `roamingNetworkOperator` by signing keys of as many holders as the
  trust anchor and the key statement of its version require, each certified by an identity key the trust anchor names, or
  that a statement signed by them names, valid when it signed and when checked, and allowed to sign for the `party`,
  counted per holder as for attestations (8.5, 8.6); the checkpoint's `eTags` MUST be the ones of that version. Without
  such a checkpoint it starts from the head: the snapshot (8.5) MUST carry attestations of its head that verify against
  the trust anchor as a proof of its root does (8.4, 8.6): the roaming network pruned to its own properties, with its
  operator and its keys, every child array pruned. A checkpoint or snapshot not anchored is refused, and asked for again
  later. POI3 starts so in `TryFromAnchoredCheckpointSnapshot` and `TryFromAnchoredSnapshot`, which its peer uses.
- **Replacing a history:** a server or client holding a history replaces it by one of the other server only (a) in the
  next epoch (11.4), or (b) when the other server knows none of its commits (`commits {have}` answering `NotFound`, e.g.
  as it compacted them away, 10.6) by a history joined from a checkpoint proving to follow its head and every tip: each is
  a commit the new history holds, or one of the commits of that checkpoint or of one before it in its line, as its proof
  tells (10.4, `commitProof {commitId}`), every checkpoint between named by the one after it as its `previousId`. A
  snapshot of the head proves nothing of the commits before it, and a commit not pushed yet is known nowhere else.
  Otherwise it MUST refuse: it keeps its history, with its commits not pushed yet, and asks again after waiting longer,
  as after any failure, so that a server rolled back, restored from an old backup or made up rolls back none of its
  peers. It MUST NOT replace it by one of an epoch before. Starting anew regardless, discarding what the other server does
  not hold, is the explicit choice of whoever runs it (`ResetHistoryAsync` of POI3).

### 10.6 Compaction and archives

A history that has checkpoints drops older commits only before the commit of one of them, so that
every root is the commit of a checkpoint, and keeps all checkpoints. Where conflicting side branches exist whose
quorum-anchored revision (5.3) is strictly lower than that of the head and that do not follow the candidate new root
(a checkpoint commit at or behind `head.revision − retainCommits`, or without checkpoints a commit on the head's line
at least `maxRevisionsBehindHead` behind the head), compaction prunes those abandoned side-branch commits so an
unquorumed branch started long ago cannot prevent compaction indefinitely; active branches that follow the new root are
kept. A server SHOULD archive the canonical commits from the old root to the new root before dropping them: a
checkpoint proves only what someone can still show. A server that compacts only once a checkpoint is witnessed counts
a witness signature only where its witness is one the server trusts and it verifies under the key trusted for that
witness, valid at its `signedAt`, and counts the witnesses of one organization once, as in 14.14; it compacts to
the commit of such a checkpoint only, not to that of a newer one the retention allows as well that lacks them:
compaction drops commits for good, and a witness signature anybody can make must not bring it about. A server
compacting by the size of its log follows the same rule; asking for witnesses, it drops no commits of a history without
checkpoints, as no witness signed anything there. It SHOULD tell whoever runs it while it keeps commits only because no
checkpoint carries the witness signatures asked for, as its store keeps growing until one does. Asking for no witnesses, it drops commits only before the
commit of a checkpoint carrying the quorum of the operator (10.2), or of any checkpoint where the version of its commit
names no operator with signing keys; with no such checkpoint, it only writes its log anew.

The **archive** of a history has one **segment** per compaction, numbered from 1, never changed once
written: the snapshot of the root before the compaction (`commit`, `roamingNetwork`, `effectiveLastChanges`,
without runtime status) and every commit dropped after it, in their order, ending with the new root.
A segment alone gives every version from its root to its end again, and its commits, with the root, prove
the commits of every checkpoint between them (10.4). Segments follow each other: the root of one is the end
of the one before. What a segment holds:

```json
{ "number": 1, "rootId": "<root before>", "endId": "<new root>", "fromRevision": 0, "toRevision": 4711,
  "size": 4711, "commitIds": [ "…" ], "archivedAt": "2026-10-19T12:00:00.000Z" }
```

A server archives before it drops: an archive failing fails the compaction. When checkpoints whose `commitId` lies in
the archived range `(rootId .. endId]` (or `rootId` for the first segment) name `priceStatements` (12.3) or
`statusStatements` (12.6), the segment (`"https://open.charging.cloud/contexts/wwcp/roamingNetwork/archiveSegment/v1"`)
also persists them in optional `"checkpointPriceStatements": [{ "checkpointId": "…", "priceStatements": [ … ] }]` and
`"checkpointStatusStatements": [{ "checkpointId": "…", "statusStatements": [ … ] }]` (both omitted when empty so
segments without checkpointed statements stay byte-for-byte unchanged). Once durably archived, a history MAY drop those
statement lists from live memory and serve `GET …/checkpoints/{checkpointId}/priceStatements[/{digest}/proof]` and
`…/statusStatements[/{digest}/proof]` from the archive segment. It serves archived commits as
it serves the commits it holds (`GET ~/RNs/{RN_Id}/history/commits/{commitId}`, and their proofs), the list
of the segments as `GET ~/RNs/{RN_Id}/history/archive` and a segment as
`GET ~/RNs/{RN_Id}/history/archive/{number}` (`{info, base, commits, checkpointPriceStatements?, checkpointStatusStatements?}`).

**GDPR archive redaction:** when personal data in an archive segment must be erased (GDPR Art. 17, e.g. a private
charging pool's `address` or contact text), the segment is rewritten in redacted form while preserving every commit
identification, version ETag and checkpoint Merkle proof:

- **What is erased:** erasing an entity erases all below it, at any depth, e.g. with a charging pool its charging
  stations and their EVSEs. The roaming network itself and its operator can not be erased so: what they say is part of the
  root of every version, and without it nothing of `base` could be verified. Whoever is asked for it MUST refuse, rather
  than give the segment back as redacted.
- **Base snapshot (`base`):** when an entity in `base.roamingNetwork` is redacted, `base.roamingNetwork` is replaced by
  `"prunedRoamingNetwork"`, an `effectiveTree` representation (`8.2`, hashed with `hashAlgorithm`, default the first
  `effectiveTree` ETag algorithm of `base.commit.eTags`) in which erased leaves are omitted from partial child arrays
  (`{@size, @leaves}` carrying only the remaining siblings and their RFC 9162 `@auditPath` hashes, or `{"@merkleRoot", "@size"}` when
  every child of an array is erased). Because `POIEffectiveTree` hashes bottom-up over skeletons and `@auditPath`
  digests, `base.prunedRoamingNetwork` still computes the **exact `effectiveTree` ETag** in `base.commit.eTags`, every
  non-erased entity in `base` stays provable, and a proof of what was erased is no longer possible. The
  `effectiveLastChanges` of what is erased are left out. `hashAlgorithm` given as `null` is not left out, and refused.
  Redacting a segment again redacts `base.prunedRoamingNetwork` further in the same way: a partial child array loses the
  leaves of what is erased, as the audit paths of the others hold its hash, a complete one becomes partial, and one no child
  is left of becomes `{"@merkleRoot", "@size"}`; its root stays the one in `base.commit.eTags`.
- **Commits (`commits`):** any commit whose `changeSet` touched an erased entity, or one that was below it in the
  version before the commit or is in the one after it, omits `changeSet` and `signatures`, whether the change names its
  parent or not, also where only an earlier commit of the segment added it. Where the segment no longer says what embeds
  an entity a change names, e.g. as its base is pruned or the commit adding it redacted already, the entity counts as
  below every erased one that can embed it, of the charging station operator its identification names. A commit that
  touches a sibling of what is erased alone stays as it is. The redacted commit carries
  `"redacted": { "erasedAt": "…", "entities": [{ "entityType": "…", "entityId": "…" }], "reason"?: "…" }`, `entities`
  being those whose erasure was asked for, not those below them, while
  keeping `"@id"` (`commitId`), `"roamingNetworkId"`, `"revision"`, `"eTags"` and `"parentIds"` unchanged. Because a
  checkpoint's `commits` Merkle tree (10.4) hashes leaves `{ commitId, eTags, revision }` without `changeSet`, every
  redacted commit's `@id`, `revision` and `eTags` remain cryptographically verifiable against the signed checkpoint's
  `commits` root (`verifyArchiveSegment` / `ArchiveSegmentRedactor.TryVerify`).
- **Archived statements (`checkpointPriceStatements`, `checkpointStatusStatements`):** a price or status statement of an
  erased entity, or of one that was below it in a version of the segment, is replaced at its place in the batch by
  `{ "digest": "…", "redacted": { "erasedAt": "…", "entities": [ … ], "reason"?: "…" } }`: its digest (12.2, 12.6) in
  64 lowercase hexadecimal digits, and a marker as that of a commit. A batch holding an erased statement is given in the
  order of the tree of its checkpoint (12.3, 12.6), as that of an erased one can no longer be calculated. As the leaves of
  that tree are the digests, the root of the checkpoint still proves every other statement of the batch, and the digest
  goes on being the `previous` of the next statement of its entity; the statement itself, and so its proof, is no longer
  given. A digest is no anonymous rest: a status statement holds little that can not be guessed, so whoever knows the
  entity and about when can try the times and statuses until the digest fits. Whoever must exclude this as well has to
  give up the whole batch, and with it the proof of the other statements of its checkpoint.

**Verifying a segment** (`verifyArchiveSegment` / `ArchiveSegmentRedactor.TryVerify`): its commits, redacted or not,
follow each other from the root on, each of the network of the root, of the revision after the one before and naming
it among its `parentIds`; the last is `endId` at `toRevision`. `number` is at least 1, `size` the number of the
`commitIds`, and `archivedAt` a timestamp as section 1 writes them. `base` names `commit`, either `roamingNetwork` or
`prunedRoamingNetwork`, and otherwise at most `@context`, `timestamp`, `hashAlgorithm`, `effectiveLastChanges`,
`runtimeStatus`, `epoch`, `checkpoint`, `attestations` and `keyStatements`, and a batch of archived statements its
`checkpointId` and its statements alone: any other property is refused, as nobody would read it, nor erase what it
says. A redacted commit has no `@context` or that of a commit, and its `parentIds`, like `entityType` and `entityId`
of a marker, are texts. Every element of `checkpointPriceStatements` and `checkpointStatusStatements` is a batch
naming its `checkpointId`, every element of a batch a statement or an erased one; anything else is refused, not passed
over. In a batch holding an erased statement the others MUST be in the order of the tree, and no statement may be
named twice. A redacted commit MUST be proven by the `commits` root of a checkpoint given, and an erased statement by
the root of its own: without it either is no more than a claim. A checkpoint given twice MUST be refused. The result
counts, for the archived price and for the status statements, the batches supplied, read and matching the root of a
checkpoint given (`priceCoverage`, `statusCoverage`: `supplied`, `parsed`, `integrityVerified`, `authorityVerified`,
`missingCheckpointIds` of the batches whose checkpoint was not given), and names the commits, the root included, no
checkpoint given proves (`uncoveredCommitIds`). Checkpoints merely given authenticate nothing: `authorityVerified` is
`0` there.

**Trusted archive segments** (`verifyTrustedArchiveSegment` / `TrustedArchiveSegment.TryVerify`) verify a segment
against an authenticated checkpoint line, with the witnesses, the number of witnesses required and the revocations of
the verifier (14.2, no publication required):

1. A trusted archive takes at least one checkpoint, each with the roaming network operator of its time; none is refused
   ("A trusted archive requires authenticated checkpoints").
2. Each checkpoint is authorized as historical meter evidence checkpoints are (14.2): of the network, signed by the RNO
   quorum and as many trusted witnesses as required, each signature under the operator at its `signedAt`. Ordered by
   their `sequence`, the checkpoints form a line (14.5); the same checkpoint twice does not follow itself.
3. Every commit of the segment is of the epoch of its root ("Archive commits must belong to the same epoch"), and the
   head of every checkpoint is a commit of the segment, of its network and epoch, with the revision and the ETags of that
   commit ("Authenticated checkpoint head does not match the archive segment").
4. A segment beginning after revision 0 may begin with the head of the checkpoint before: the first checkpoint, where
   its commit is the root, authenticates the root directly. It stands among the `authorities` but not among the
   `verifiedCheckpointIds`, as the commits Merkle tree of the commits before the root is not rebuilt.
5. The checkpoints prove the root and every commit ("The authenticated checkpoint line does not cover every archive
   commit"), and every archived statement batch names one of them ("An archived statement batch lacks an authenticated
   checkpoint").

The result is that of verifying the segment, with `authorityVerified` counting the batches the checkpoints cover, and
`authorities`: per checkpoint, in the order of their `sequence`, its `checkpointId`, the holders it was `signedBy` and
the witnesses it was `witnessedBy`. The signatures of the statements, whether the batches supplied are all there are,
and whether a price applied, remain checks of their own.

### 10.7 Open points

1. **Archives and GDPR erasure (erasure resolved in section 10.6):** `checkpointPriceStatements`,
   `checkpointStatusStatements`, `prunedRoamingNetwork` base redaction and `redacted` commit stubs preserving checkpoint
   Merkle verifiability are specified in 10.6; jurisdiction-specific archive retention periods remain deployment policy.
2. **Witness discovery (resolved in section 13.4):** a client learns independent checkpoint and price-publication
   witnesses, their organizations, network scopes, keys and public HTTPS endpoints from curator-signed discovery lists
   (`trustList/v1`, section 13.4), materializing local `TrustedWitness` sets and `WitnessPublicationPolicy` objects only
   after explicit review and selection.


## 11. Epochs

An **epoch** is one history of a roaming network under one set of **profiles**: the algorithms and
formats its identifications, trees and signatures are calculated with. A new epoch begins only when
these must change, not periodically: when an algorithm becomes weak (crypto agility, e.g. from SHA-256
to SHA-512 identifications, or from ECDSA to ML-DSA signatures), when the canonicalization changes, or
after the RNO lost control of its keys. Checkpoints make periodic restarts unnecessary (section 10).
Every history begins in epoch 1. Its commits do not name it (5.1); its checkpoints do, as every checkpoint
names its epoch (10.1).

### 11.1 Profiles

```json
{ "epoch": 2,
  "profiles": { "canonicalization": "styx-canonical-json-v1", "identificationHash": "sha512",
                "commit": "https://open.charging.cloud/contexts/wwcp/roamingNetwork/commit/v3",
                "checkpoint": "https://open.charging.cloud/contexts/wwcp/roamingNetwork/checkpoint/v1",
                "priceStatement": "https://open.charging.cloud/contexts/wwcp/roamingNetwork/priceStatement/v1",
                "signatureAlgorithms": [ "Ed25519", "ML-DSA-65" ] } }
```

- **canonicalization:** of everything hashed and signed; `styx-canonical-json-v1` (section 1).
- **identificationHash:** `sha256`, `sha384` or `sha512`: the hash of the identifications of commits
  (5.1) and checkpoints (10.1), and of the trees of checkpoints. An identification is the digest in
  lowercase hexadecimal digits, 64, 96 or 128 of them: its length tells the hash. The first epoch has
  `sha256`.
- **commit, checkpoint, priceStatement:** the contexts of their contents and signatures (section 4).
- **signatureAlgorithms:** the COSE names of the signature algorithms the epoch accepts, for the
  signatures of change sets, commits, checkpoints, attestations, key statements, certificates of signing keys
  and price statements;
  every one the implementation signs with, when empty, as in the first epoch. An absent `signatureAlgorithms` is read
  as `[]`, and the profiles are identified and signed as written with it: `"signatureAlgorithms": []` included.

A server MUST refuse profiles it can not calculate. The `effectiveTree` ETags follow the
`treeHashAlgorithms` of the roaming network (8.3), which its operator changes within an epoch; the
`json` and `cbor` ETags stay SHA-256, as the `effectiveTree` ETags bind the content with the stronger
hashes.

### 11.2 The end of an epoch

The last checkpoint of an epoch is **final**: `"final": true` with `"next": {"epoch": …, "profiles": …}`,
the next epoch, made by the RNO, signed with the algorithms of the ending epoch, and signed by the
witnesses. Its commit is the head, when it is the only tip: open branches are merged first. It may name
the commit of the checkpoint before it, its commits then being that commit alone. The epoch takes no
commit and no checkpoint after it.

A server MUST NOT refuse a final checkpoint because its commit is not the head there: the server may hold
commits the RNO did not have when it closed the epoch. Such commits stay behind in the ending epoch, where
they can still be read, and the next epoch starts without them (11.4), also without the key statements they
made (8.6), the runtime status of entities only they have, and the price and status statements (12) of an
entity, a charging tariff or a signing key only they have: their change sets name a version of the ending
epoch, so their owners make and sign them anew for the next one.

### 11.3 The start of the next one

The **genesis** of the next epoch has the version of the commit of the final checkpoint: nothing is
applied, its `revision` is 0, and it names the epoch and its profiles:

```json
{ "@context": "https://open.charging.cloud/contexts/wwcp/roamingNetwork/commit/v3", "roamingNetworkId": "rn1", "revision": 0, "epoch": 2,
  "eTags": [ <the ETags of the final checkpoint> ], "profiles": { … } }
```

identified with its `identificationHash`. A server MUST refuse it unless its version leads to the
`eTags` of the final checkpoint. Every commit after it names `"epoch"` as well, so that no commit of
one epoch is one of another, and commits of different epochs are never merged.

The first checkpoint of the epoch (sequence 0) names the final checkpoint of the one before,
`"previous": {"epoch": 1, "checkpointId": "…", "eTags": [ … ]}`, and is signed with the algorithms of
both epochs, so that a verifier trusting only the old ones follows into the new epoch. Its signatures
are accepted with the algorithms of either epoch, every later one only with those of its own; a
signature of an algorithm neither epoch accepts MUST be refused. A server knows the profiles of the
epoch before from the epoch it closed, those of the first epoch are the default ones, and a snapshot of
an epoch after the second names them: its `epoch` is `{epoch, profiles, previous?, previousProfiles?}`.
A server not knowing them accepts the signatures of the first checkpoint only with the algorithms of
its own epoch.

A snapshot of the genesis of an epoch may leave `epoch` out: the genesis names its epoch and its profiles
itself. A snapshot of a later commit of an epoch after the first one MUST be refused without it, as such a
commit names only the number of its epoch, not the profiles.

### 11.4 Moving on

A server applies nothing: it starts the next epoch from the version it has and checks the new genesis
against the final checkpoint. Every server doing so makes the same genesis, and takes the commits of
the epoch from there. The runtime status is taken along, and of the current price and status statements
those signed with an algorithm of the next epoch whose entity, charging tariffs and signing key, valid at
`signedAt`, are ones of the genesis (12.2, 12.6): any other one, which the next epoch would refuse, is not,
and its entity has no current statement there. Its chain goes on all the same (12.1):
the next statement of the entity, signed with an algorithm of the next epoch, has the next `sequence`
and names the last statement of the epoch before as `previous`, which no server checks across the
epochs, as none holds it as the current one there (12.2).

- **The server of the RNO** closes the epoch, starts the next one, and serves it in place of the old
  one (`TryServeNextEpoch`): the WebSocket of the old epoch closes, the one of the new epoch answers at
  the same URL, and the old epoch stays readable.
- **A peer** asks the other server for its epoch (`epoch`) before it catches up. When the other server
  is in the next epoch, a history holding the final checkpoint starts the next epoch itself; one without
  it starts from the other server, as from its start, anchored in the trust anchor as there (10.5), and only in a later
  epoch. Its head is checked against the trust anchor the peer holds: an operator changing its identity keys with the
  epoch, e.g. to post-quantum ones, names them in a key statement signed by identity keys that trust anchor names, which
  the peer then trusts as well (8.6, succession), or its peers are given the trust anchor of the new keys. A history in an epoch the other server has
  not reached yet waits for it, and asks again later; none goes back to an epoch before.
- **Status of an epoch:** `active`, `closing` (final checkpoint there, witnesses still signing, the next
  epoch not started here), `closed` (the next epoch started here).

### 11.5 Old epochs

Old epochs stay readable, and their checkpoints keep proving their commits (10.4):

```
GET ~/RNs/{RN_Id}/history/epoch                                     the current epoch: { epoch, profiles, status,
                                                                    previous?, finalCheckpointId? }
GET ~/RNs/{RN_Id}/history/epochs                                    every epoch served, in their order
GET ~/RNs/{RN_Id}/history/epochs/{epoch}/checkpoints[/{checkpointId}]  its checkpoints
GET ~/RNs/{RN_Id}/history/epochs/{epoch}/commits/{commitId}[/proof]    a commit, and its proof in a checkpoint
```

### 11.6 Open points

1. **Evidence records (resolved in section 14.13):** before an algorithm of an old epoch becomes weak, RNO quorums
   and/or independent witnesses issue post-quantum `checkpointEvidenceRecord/v1` records (after RFC 4998) hashing and
   re-signing historical checkpoints under stronger hashes (`sha384` / `sha512`) and post-quantum signature algorithms
   (`ML-DSA-65` / `ML-DSA-87`), with renewal chaining (`sequence`, `previousRecordDigest`).
2. **Lost keys (resolved in section 14.14):** when an RNO loses a majority of its identity keys and cannot sign the
   `final` checkpoint of `abandonedEpoch`, surviving RNO holders together with independent witnesses of the latest
   witnessed checkpoint sign an `epochRecovery/v1` ceremony document; verifiers validate the witness quorum and
   `recoveryGenesis` fail-closed without silent auto-trust.
3. **Price and status statement digests** stay SHA-256 (`https://open.charging.cloud/contexts/wwcp/roamingNetwork/priceStatement/v1`
   and `https://open.charging.cloud/contexts/wwcp/roamingNetwork/statusStatement/v1`); later contexts change them.
4. **Archived epochs:** when a server drops an old epoch, and where it is kept then.
5. **Anchored signing times:** `signedAt` of evidence records (14.13) and of other signatures is stated by the signer;
   a time stamp of an independent authority (RFC 3161) or a witness log would prove when a signature was made.

## 12. Prices at runtime

Charging tariffs are content: they change slowly and are proved by checkpoints (section 10). Ad hoc
prices that change by the minute, like status messages in DATEX II, are the **price status** of
charging pools, charging stations and EVSEs: runtime data without versions,
`{"prices": [{"chargingTariffId": …, "elements": [ … ]}, …]}`, the elements replacing those of charging
tariffs of their operator. Their evidence differs: a **price statement**, signed by the charging station
operator with one of its signing keys (section 4.1) when it sets the price.

```json
{ "roamingNetworkId": "rn1", "entityType": "EVSE", "entityId": "DE*GEF*E1*1",
  "priceStatus": { "prices": [ … ] },
  "validFrom": "2026-10-19T12:00:00.000Z", "validUntil": "2026-10-19T12:15:00.000Z",
  "sequence": 1017, "previous": "<digest of statement 1016 of this entity>",
  "after": "<id of the latest checkpoint the operator knew>",
  "role": "chargingStationOperator", "signer": "DE*GEF", "signedAt": "2026-10-19T11:59:58.000Z",
  "algorithm": "ES256", "keyId": "<key @id>", "value": "<Base64>" }
```

### 12.1 Representation and signature

- **entityType, entityId:** `ChargingPool`, `ChargingStation` or `EVSE`, and its identification, written
  as the roaming network writes it. Identifications that are equal without `*` and whitespace, ignoring
  case, as `DE*GEF*E11` and `DE*GEF*E1*1`, are one entity with one chain; a statement naming it in another
  spelling is refused. Its operator is the one of the identification: `signer` names it, `role` is
  `chargingStationOperator`.
- **priceStatus:** the price status, signed as it is written. A reader keeps it as given, numbers with a
  fraction as decimals, and checks that it is one: every `chargingTariffId` of its prices is the identification of a
  charging tariff, `{operatorId}*T{suffix}` (section 2). A statement naming another text is no price statement and is
  refused before its signature is looked at, and so is one without a price status or with one that is none:
  - a price status holds its `prices`, an array, and no other property;
  - the prices of a charging tariff hold its `chargingTariffId` and its `elements`, and no other property;
  - each charging tariff is named once, compared as `ChargingTariff_Id` compares them, its operator as an operator, its
    suffix without case and `*`: `DE*GEF*T_dc` names `DE*GEF*T_DC`;
  - the `elements` are at least one, each a JSON object read as those of a charging tariff, with at least one price
    component;
  - the `elements` are written as a charging tariff holds them (section 2, "Written forms"), as a version holds the
    elements of a tariff: an element, a price component or restrictions naming a property their type does not define, a
    number given as a text, the days of the week out of their order, the JSON-LD context of an embedded object are
    refused. A reader not knowing a restriction would else apply a price where its signer did not, and two readers
    would price one session differently;
  - a `@context` names its own (1.1): of a price status
    `https://open.charging.cloud/contexts/wwcp/roamingNetwork/chargingPrices/v1`, of the prices of a charging tariff
    `https://open.charging.cloud/contexts/wwcp/roamingNetwork/chargingTariffPrices/v1`.
- **validFrom, validUntil:** when it is valid, written as in section 5.4. `validFrom` is not before
  `signedAt`; without `validUntil`, it is valid until the next statement of its entity. Either way it is valid no
  longer than the key it is signed with: an operator replacing that key states the price status of its entities
  anew with the next one before it expires.
- **Chain per entity:** `sequence` is 0 for the first statement of an entity and one more for every next
  one, at most 2^53 − 1, the highest integer every JSON reader holds exactly: a chain there ends;
  `previous` is the digest of the statement before, absent for sequence 0. The **digest** of a
  statement is the SHA-256 of its signature input (below), `value` left out, as 64 lowercase hexadecimal
  digits. Statements are neither reordered nor withdrawn unnoticed. Without `value`, as the identifications
  of commits and checkpoints: another valid signature of the same statement, as the ECDSA twin `(r, n − s)`
  anybody can make of a signature `(r, s)`, is the same statement, neither a second one of its sequence nor
  a split view of its operator. A chain goes on in the next epoch (11.4).
- **Not before:** `after`, if given, names the latest checkpoint the operator knew: the statement was made
  after it.

The signature input is the canonical JSON of the statement without `value`, its `@context`
(`https://open.charging.cloud/contexts/wwcp/roamingNetwork/priceStatement/v1`), `algorithm` and `keyId` included, as for an attestation (8.5). The key MUST be a signing key of the
operator of the entity, valid at `signedAt`, that may sign `priceStatements` (4.1). The CBOR representation has the keys and values of the JSON
one.

### 12.2 Taking a statement

A server takes a price statement only when it is one of its roaming network, its entity is one of the
head, it is signed by a signing key of the operator of the entity in the head, valid at `signedAt`, every
charging tariff it names is one of that operator, and it is not over (`validUntil`). Against the current
statement of its entity, if there is one:

- the same statement again is known already;
- one of a lower sequence is out of date;
- another one of the same sequence is refused: two statements of one sequence are a split view;
- the next one MUST name the digest of the current one;
- a later one is taken: the statements in between did not reach this server - up to 1,000,000 beyond the
  current one; one further is refused, as is any beyond 2^53 − 1.

Taken, it is the current statement of its entity and sets its price status as of `validFrom`. A server
holding a signing key of an operator states every change of the price status of the entities of that
operator, following their current statements; when its statements have a `validUntil`, it states the
price status anew before they end. Servers keep the statements they take in their store, so that a chain
goes on after a restart.

### 12.3 Checkpoints

A checkpoint (section 10.1) MAY carry `"priceStatements": {"@merkleRoot": …, "@size": …}`: the Merkle tree
hash (8.2, RFC 9162) of the price statements its server took since the previous checkpoint and that were
signed before it (`signedAt` not after `createdAt`), in the ordinal order of their entity types and
identifications, then of their sequences; a leaf is the 32 bytes of the digest of a statement. It is part
of the content the checkpoint identification is calculated over. A checkpoint naming no statements has
no `priceStatements` and is identified as before. A server keeps a bounded number of statements per
operator for its next checkpoint, 100,000 by default: an operator stating more drops its own oldest,
never those of another operator.

A server checks the statements a checkpoint names when it gets them along with it
(`GET ~/RNs/{RN_Id}/history/checkpoints/{checkpointId}/priceStatements`, or `priceStatements` of
`pushCheckpoints`): their tree is the one of the checkpoint, every one was signed before it by a
signing key of its operator in the version of the commit of the checkpoint or of the checkpoint before,
valid at `signedAt`, with an algorithm of the epoch of the checkpoint (11.1), and no two of one entity (12.1) and
sequence differ; it MUST refuse the checkpoint with them otherwise. A server that does not get them takes the
checkpoint all the same; a witness signs a checkpoint naming price statements only after it checked them (10.2).

A proof that a statement is named by a checkpoint is the statement with its index and audit path:

```json
{ "checkpointId": "<checkpoint id>", "priceStatement": <the statement>,
  "@index": 17, "@size": 118, "@auditPath": [ "<hex>", … ] }
```

The verifier calculates the root from the digest of the statement, `@index`, `@size` and the audit path,
and MUST refuse the proof unless it is the `priceStatements` root of the checkpoint, the `signedAt` of the
statement is not after the `createdAt` of the checkpoint, and that checkpoint carries the signatures it
requires: then the statement was made before the checkpoint. The proof does not show whether a server
checked the times.

### 12.4 Evidence

A driver's app gets the proof of a charging station (8.4) and the current statements of its pool, of the
station and of its EVSEs, and checks them offline: the proof against the identity keys of the roaming
network operator it pinned (8.6), each statement against what the proof gives: its entity below its
operator, the signing key of the operator it is signed with, valid at `signedAt` and when charging begins, as the
statement is valid no longer than its key (12.1), and that it is valid when charging begins.
Of the statements of one entity it is given, statements in between may be missing, but not more than a
server would have taken (12.2): the app MUST refuse a statement lying more than `1,000,000` beyond the one
before it (`The price statement <sequence> of the <entityType> '<entityId>' lies more than 1000000 beyond
the one before, <sequence before>!`), and one directly after another one that does not name its digest.
Its prices apply to the charging tariffs the proof gives, those of the EVSE. The app keeps the
statement, the proof of the station and later the proof of the statement in a checkpoint: it was made
after the checkpoint `after` names, and before the one naming it, which witnesses signed.

### 12.5 Over HTTP and the WebSocket

```
GET  ~/RNs/{RN_Id}/CSs/{CS_Id}/priceStatements        the statements of the pool, the station and its EVSEs
GET  ~/RNs/{RN_Id}/EVSEs/{EVSE_Id}/priceStatements    those of the pool, the station and the EVSE
GET  ~/RNs/{RN_Id}/CSOs/{CSO_Id}/CPs/{CP_Id}/CSs/{CS_Id}/priceStatements, …/EVSEs/{EVSE_Id}/priceStatements
GET  ~/RNs/{RN_Id}/history/priceStatements            the current statement of every entity
POST ~/RNs/{RN_Id}/history/priceStatements            { priceStatements: [ … ] }: taken in their order;
                                                      { taken, known, outdated, refused, refusals },
                                                      422 when one was refused
GET  ~/RNs/{RN_Id}/history/checkpoints/{checkpointId}/priceStatements                  those a checkpoint names
GET  ~/RNs/{RN_Id}/history/checkpoints/{checkpointId}/priceStatements/{digest}/proof   the proof of one
```

The WebSocket of a history has the actions `priceStatements` (`{chargingStationId}`, `{EVSEId}` or all),
`addPriceStatements`, `checkpointPriceStatements` and `priceStatementProof`, and the topic
`priceStatements` (action `priceStatement`). A statement needs no authorization: it is signed by the
operator of its entity. A peer takes the statements of the other server and pushes those taken here, and
gets the statements of a checkpoint along with it.

### 12.6 Operational status statements

Live WebSocket status pushes (`statusUpdates` of `statusUpdate/v1`) stay unsigned and low-latency for map views and
routing. Where auditable evidence of availability or reservations is required (e.g. AFIR uptime compliance audits,
SLA reporting, or disputed EVSE reservations), a charging station operator MAY sign optional **status statements**
analogous to price statements:

```json
{ "roamingNetworkId": "rn1", "entityType": "EVSE", "entityId": "DE*GEF*E1*1",
  "status": "reserved", "adminStatus": "operational",
  "reservation": { "reservationId": "RES-2026-0042", "expiresAt": "2026-10-19T12:30:00.000Z",
                   "eMobilityProviderId": "DE-EMP", "holderCommitment": "<64 lowercase hex digits>" },
  "validFrom": "2026-10-19T12:00:00.000Z", "validUntil": "2026-10-19T12:30:00.000Z",
  "sequence": 42, "previous": "<digest of statement 41 of this entity>",
  "after": "<id of the latest checkpoint the operator knew>",
  "role": "chargingStationOperator", "signer": "DE*GEF", "signedAt": "2026-10-19T11:59:58.000Z",
  "algorithm": "ES256", "keyId": "<key @id>", "value": "<Base64>" }
```

- **Representation, canonical values and privacy:**
  - `entityType` (`ChargingPool`, `ChargingStation` or `EVSE`), `entityId` (in the exact spelling of the roaming
    network; equivalent spellings share one chain via `ChainOf(entityType, entityId)`), `validFrom` (≥ `signedAt`),
    optional `validUntil` (> `validFrom`), `sequence` (`0`..`2^53 − 1`), `previous` (absent iff `sequence == 0`, else 64
    lowercase hex digits), optional `after`, `role` (`"chargingStationOperator"`), `signer`, `signedAt`, `algorithm`,
    `keyId` and `value` follow the exact rules of section 12.1.
  - `status` is mandatory and MUST be one of the canonical camelCase operational statuses of `entityType`:
    - `EVSE`: `"available"`, `"blocked"`, `"charging"`, `"doorNotClosed"`, `"error"`, `"inDeployment"`, `"inoperative"`,
      `"occupied"`, `"offline"`, `"outOfOrder"`, `"outOfService"`, `"pluggedIn"`, `"removed"`, `"reserved"`,
      `"unavailable"`, `"unknown"`, `"unspecified"`, `"waitingForPlugin"`;
    - `ChargingStation` and `ChargingPool`: `"available"`, `"charging"`, `"error"`, `"inDeployment"`, `"offline"`,
      `"outOfService"`, `"partialAvailable"`, `"planned"`, `"removed"`, `"reserved"`, `"unknown"`, `"unspecified"`.
  - `adminStatus`, optional, MUST be one of the canonical administrative statuses of `entityType`: `"inDeployment"`,
    `"internalUse"`, `"operational"`, `"outOfService"`, `"planned"`, `"unknown"`, `"unspecified"` (and `"blocked"` for
    `EVSE`).
  - `reservation`, optional, is permitted ONLY when `status == "reserved"` (and MUST be refused for any other `status`)
    and holds exact properties `{ "@context"?, "reservationId", "expiresAt"?, "eMobilityProviderId"?,
    "holderCommitment"? }` (embedded `@context` omitted; when standalone,
    `"https://open.charging.cloud/contexts/wwcp/roamingNetwork/statusReservation/v1"`): `reservationId` is a non-empty
    text without leading or trailing whitespace, `expiresAt` is a timestamp ≥ `validFrom` (and ≤ `validUntil` when
    `validUntil` is given), `eMobilityProviderId` is a valid `EMobilityProvider_Id` written in canonical form (`DE-EMP`),
    and `holderCommitment` is 64 lowercase hexadecimal digits (e.g. `SHA-256(salt || contractOrToken)` so a driver or
    EMSP proves reservation ownership in a dispute without publishing personal data in checkpoints).
- **Signature input and digest:** the signature input is the canonical JSON of the statement without `value`, with its
  `"@context": "https://open.charging.cloud/contexts/wwcp/roamingNetwork/statusStatement/v1"`. Its **digest** is the
  SHA-256 of that signature input, as 64 lowercase hexadecimal digits. The signing key MUST be a signing key of `signer`
  valid at `signedAt` that may sign `statusStatements` (section 4.1; a key naming no `usages` signs everything of its
  party).
- **Taking, checkpoints and transport:**
  - Taking a status statement follows section 12.2 (`Taken`, `Known`, `Outdated`, `Refused`, split-view refusal on same
    `sequence` with another digest, gap at most `1,000,000`) and updates the entity's runtime `status` (and
    `adminStatus` when present) as of `validFrom`. When no `StatusStatementSigners` are configured on a server, runtime
    status updates incur zero signing or storage overhead.
  - A checkpoint (10.1) MAY carry `"statusStatements": { "@merkleRoot": "<hex>", "@size": … }` over the 32-byte digests
    of status statements taken since the previous checkpoint (`signedAt` ≤ `createdAt`), ordered by `(entityType,
    entityId, sequence, digest)`, omitted when `@size == 0` so checkpoints without status statements keep identical
    identifications. A server getting them along with the checkpoint checks them as the price statements (12.3), each
    with an algorithm of the epoch of the checkpoint (11.1), and MUST refuse the checkpoint with them otherwise.
    Witnesses naming checkpointed status statements check them before signing (10.2). Inclusion of one
    statement is proved by `"https://open.charging.cloud/contexts/wwcp/roamingNetwork/statusStatementProof/v1"`
    (`{ checkpointId, statusStatement, @index, @size, @auditPath }`), analogous to 12.3: a proof of a statement signed
    after the checkpoint was created MUST be refused as well.
  - `POI_API` serves status statements symmetrically to 12.5 under `…/CSs/{CS_Id}/statusStatements`,
    `…/EVSEs/{EVSE_Id}/statusStatements`, `GET`/`POST ~/RNs/{RN_Id}/history/statusStatements`,
    `GET ~/RNs/{RN_Id}/history/checkpoints/{checkpointId}/statusStatements` and `…/{digest}/proof`, and over the
    WebSocket via `statusStatements`, `addStatusStatements`, `checkpointStatusStatements`, `statusStatementProof` and
    topic `statusStatements` (push action `statusStatement`).

### 12.7 Open points

1. **Retention (resolved in section 10.6):** `RoamingNetworkArchiveSegment` (`archiveSegment/v1`) persists
   `checkpointPriceStatements` and `checkpointStatusStatements` before compaction drops them from live memory, keeping
   archived statement lists and Merkle inclusion proofs servable alongside archived commits.
2. **A server without a store** starts the chains of its operators at 0 again after a restart, unless it
   takes the current statements of another server first, as a peer does when it connects; the others
   refuse what it states before as out of date.
3. **Status (resolved in sections 12.6 and 14.11):** optional CPO-signed `statusStatements`, checkpoint inclusion proofs
   and auditable availability / reservation verification are specified in 12.6 and 14.11, while unsigned WebSocket
   status pushes remain unchanged for live views.


## 13. Local trust contexts and trust transitions

Importing a trust anchor (section 8.6) MUST NOT by itself authorize its keys: a verifier given a
`RoamingNetworkTrustAnchor` trusts every identity key it pins. An application that lets its user review,
accept or exclude individual identity keys evaluates a **local trust context** (13.1) for current checks, a
**historical trust context** (13.2) for archived sessions, and follows quorum or epoch handoffs across
saved policies via **compact trust transitions** (13.3).

### 13.1 Local trust contexts

A **trust context** binds a trust anchor, the subset of its identity key `@id`s the application trusts
locally (`trustedIdentityKeyIds`), a verified key statement (8.6), and a single evaluation timestamp `at`:

- **Key statement digest** (`keyStatementDigest`): the SHA-256, as 64 lowercase hexadecimal digits, of the
  canonical JSON (section 1) of the key statement's content - the statement without `signatures`, with its
  `"@context": "https://open.charging.cloud/contexts/wwcp/roamingNetwork/keyStatement/v3"`, also where the
  statement was read embedded without `@context`.
- **Trusted holders** (`trustedHolders`): for each holder entry of the trust anchor, in its order, the
  `@id`s of that entry contained in `trustedIdentityKeyIds`. An entry with no locally trusted key stays an
  empty array in `trustedHolders` so that no key changes its holder index; the context's `authorizedAnchor`
  omits empty holder entries while keeping `minConsensus`, `urls`, `name` and `description` unchanged,
  which neither splits a holder nor lowers the quorum.
- **Evaluation:** the key statement MUST name `anchor.id` as `roamingNetworkId`. Against the key pool of
  `statement.identityKeys` and optional `otherIdentityKeys` (e.g. `operator.identityKeys` of a proof):
  - every signature whose `keyId` is in the pool MUST verify; a signature whose `keyId` is in neither is
    passed over and counts for no holder (8.6);
  - every key of a verified signature MUST be valid at `statement.signedAt`, and the statement MUST be
    valid at `at` (`signedAt` ≤ `at` ≤ `validUntil`);
  - the statement MUST group the trusted keys it names by `holder` as `trustedHolders` groups them (8.6),
    and trusted keys of at least `requiredConsensus = max(anchor.minConsensus, statement.minConsensus)`
    distinct holders MUST have signed it, two trusted keys of one holder counting once.
  Evaluating `signatures`, `signers` (`trustedHolderCount > 0`), `quorum` and `validity` separately lets an
  application inspect validly signed statements (`canTrustKeys` when `signatures` and `validity` hold)
  before a quorum is authorized locally; a `TrustContext` exists ONLY when `signatures`, `quorum` and
  `validity` all hold.
- **Binding and lifetime:** a trust context verifies ONLY at `evaluatedAt` (`at`); verifying at another
  timestamp MUST be refused until a fresh context is evaluated from current local decisions. A key
  statement verified against the context MUST match `roamingNetworkId`, `roamingNetworkOperatorId` and
  `keyStatementDigest`, and its signatures and trusted quorum are checked again: another key statement,
  even genuinely signed, MUST be refused, as a context follows no successor on its own. A context starts in
  epoch 1 unless a verified trust transition (13.3) attaches a later `epoch` (with `epochStartedAt` and the
  verified `epochs`): in a later epoch, a proof MUST name its `commitId` with the epoch's
  `identificationHash`, and only attestations in the epoch's `signatureAlgorithms` signed at or after
  `epochStartedAt` count. A trust context MUST NOT be persisted or reconstructed from a stored verdict.

### 13.2 Historical trust contexts

Archived sessions and measurements are checked at their original timestamps, after the key statements and
signing-key certificates of that time have expired, while still requiring fresh local authorization at the
time of the check (`now`):

- **From a reference statement:** given a trust anchor, a saved reference `keyStatement` with
  `reference.signedAt` ≤ `now`, and current `trustedIdentityKeyIds`, the verifier evaluates a `TrustContext`
  at `reference.signedAt` (13.1). Expiry of `reference` before `now` requires neither a server nor a new
  statement.
- **From an authority timeline:** given a current `TrustContext` and a non-empty list of verified intervals
  `{ context, from, until }` (`from` < `until`, each matching `roamingNetworkId` and
  `roamingNetworkOperatorId`), reconstructed from current local decisions and verified trust transitions
  (13.3). Looking up `authorityAt(t)` selects the entry with `from` ≤ `t` < `until` and MUST fail unless
  exactly one entry matches.
- **Operation deadline:** `validUntil` is `evaluatedAt + 60 s`, bounding one verification operation rather
  than historical document validity; no document or measurement after `evaluatedAt` (`now`) MAY be verified
  under it. The verifier reads the clock of the operation - the caller's, independent of every signed
  timestamp, and supplied by it to replay a check - when an operation under the context begins, whenever it
  looks up `authorityAt(t)` or a historical operator context at `t`, and before it returns its result. It
  MUST refuse with `Historical authorization is outside its operation deadline!` when that clock is before
  `evaluatedAt` or not before `validUntil`. A `TrustContext` of `now` (13.1) has no operation deadline.
- **Historical operator context at `t`:** given the `operator` object of a historical proof or checkpoint
  entry, a verifier MUST check that `operator["@id"]`, `statement.roamingNetworkOperatorId` and
  `statement.roamingNetworkId` match the current authority, evaluate a `TrustContext` at `t` against
  `authorityAt(t)?.authorizedAnchor` (or `current.authorizedAnchor` when the context carries no timeline)
  with `operator.identityKeys` as `otherIdentityKeys`, attach `authority?.epoch ?? current.epoch` and
  `current.epochs`, and - where the context carries no timeline - MUST refuse the historical statement if
  `context.requiredConsensus < current.requiredConsensus`.

### 13.3 Compact trust transitions

A **trust transition** delegates local authorization from one policy and key statement to the next -
optionally carrying the checkpoints of an ending epoch and the start of the next one (section 11) - signed
by holder quorums of both the old and the new policy. It does not replace full change-set replay (section 5)
or linear key-statement succession (8.6).

**Policy identity** (`PolicyIdOf`): the SHA-256, as 64 lowercase hexadecimal digits, of the canonical JSON
(section 1) of

```json
{ "holders": [ [ "<@id>", "…" ], … ], "minConsensus": 2, "network": "rn1", "urls": [ "https://…" ] }
```

`holders` as arrays of key `@id`s in the order of the trust anchor, `urls` normalized without trailing `/`
and sorted in ordinal order, so that equivalent endpoint spellings identify one policy.

**Normalized URL:** a URL is normalized as the [WHATWG URL standard](https://url.spec.whatwg.org/) serializes it: scheme
and host in lowercase, an internationalized host in Punycode (UTS #46, nontransitional), no default port, the path
segments `.` and `..` resolved, an empty path as `/`. What is percent-encoded stays as it is written, so that `/%7Epoi`
and `/~poi`, or `%c3` and `%C3`, are different URLs; only the characters the standard names for a path or a query are
encoded, in UTF-8 and uppercase digits. An implementation MUST NOT use a URI library that decodes or rewrites them.

**Representation:**

```json
{ "@context": "https://open.charging.cloud/contexts/wwcp/trustTransition/v1",
  "sequence": 0, "previous": "<64 hex digits, from sequence 1 on>",
  "fromPolicyId": "<64 hex digits>", "fromStatementDigest": "<64 hex digits>",
  "toAnchor": "WWCP/TA-2:…", "toOperator": { "@id": "DE*RNO", … },
  "signedAt": "2026-11-01T00:00:00.000Z", "validUntil": "2027-11-01T00:00:00.000Z",
  "checkpoints": [ … ], "epochChange": { "genesis": { … }, "firstCheckpoint": { … } },
  "signatures": [ { "side": "old", "algorithm": "Ed25519", "keyId": "<@id>", "value": "<Base64>" }, … ] }
```

- A reader MUST refuse any property outside `@context`, `sequence`, `previous`, `fromPolicyId`,
  `fromStatementDigest`, `toAnchor`, `toOperator`, `signedAt`, `validUntil`, `checkpoints`, `epochChange`
  and `signatures`, another `@context`, or an indented UTF-8 representation exceeding 2 MiB (`2,097,152`
  bytes): two spaces per level, a line feed after an opening bracket and after each member but the last,
  `"name": value`, no line feed at the end, empty objects and arrays as `{}` and `[]`
  (`Unsupported or excessive trust transition!`).
- `sequence` is an integer from `0` to `31`; `previous` MUST be absent for `sequence` `0` and 64 lowercase
  hexadecimal digits for `sequence` > `0`. `signedAt` and `validUntil` are written as in 5.4, anything else is
  refused, and `validUntil` MUST NOT be before `signedAt`. `toAnchor` MUST parse as a trust anchor (8.6).
- **Content, digest and signature input:** `content` is the transition object without `signatures` (its
  `@context` included). Its **digest** (`previous` of the next transition) is the SHA-256 of the canonical
  JSON of `content`, as 64 lowercase hexadecimal digits. Each entry of `signatures` has the exact properties
  `side` (`"old"` or `"new"`), `algorithm`, `keyId` and `value`; its signature input is the canonical JSON
  of `content` with `"side"`, `"algorithm"` and `"keyId"` added.

**Verification** against a current `TrustContext` (`basis`), `fromOperator`, expected `sequence`, expected
`previous`, current `epoch` and acceptance timestamp `acceptedAt`:

- `signedAt` ≤ `acceptedAt` ≤ `validUntil`, `transition.sequence == sequence`, `transition.previous == previous`;
- `fromPolicyId == PolicyIdOf(basis.anchor)`, `fromStatementDigest == basis.keyStatementDigest`,
  `toAnchor.id == basis.roamingNetworkId` and `toOperator["@id"] == basis.roamingNetworkOperatorId`;
- `fromOperator` MUST verify as a valid operator (8.6) under `basis`, and `toOperator` MUST verify under
  the target `TrustContext` (`next`) evaluated from `toAnchor` and `toOperator.keyStatement` at
  `transition.signedAt` with `toAnchor.keys` trusted;
- both operators MUST be written as the content of a roaming network holds them, embedded (section 2, "Written forms"),
  and a transition from or to one written otherwise MUST be refused, whoever signed it, e.g. one naming a property its
  type does not define, or its `identityKeys` in another order than that of their `@id`s;
- **No quorum reduction or holder splitting:** `next.requiredConsensus` MUST NOT be less than
  `basis.requiredConsensus`, and keys belonging to one holder entry of `basis.authorizedAnchor.holders`
  MUST NOT appear in more than one holder entry of `toAnchor.holders`;
- **Both quorums:** every signature MUST name a canonical `algorithm` and canonical Base64 `value` (section
  4) and verify with an identity key of its side's operator (`statement.identityKeys` and
  `operator.identityKeys`) valid at `transition.signedAt`. Counting distinct trusted holder indices on each
  side, `"old"` MUST reach `basis.requiredConsensus` and `"new"` MUST reach `next.requiredConsensus`;
- **Checkpoints and epoch handoff:** `checkpoints` MAY be absent, anything else than an array, `null` included, MUST be
  refused (`Transition checkpoints must be a JSON array!`). Each entry of `checkpoints` MUST belong to the
  current `epoch` and verify as an authorized checkpoint (14.2) under `fromOperator` at
  `checkpoint.createdAt`. When `epochChange` is present, it MUST have the exact properties `genesis` and `firstCheckpoint`:
  - `checkpoints` MUST NOT be empty, and its last entry `final` MUST name `next` (11.2) with
    `final.createdAt` ≤ `transition.signedAt`;
  - `genesis` MUST equal the deterministic genesis commit of `final.next` over `final.eTags` (11.3), and
    `firstCheckpoint` MUST have `roamingNetworkId == basis.roamingNetworkId`, `sequence` `0`,
    `epoch == final.next.epoch`, `commitId == genesis.id`, `revision == 0`, the ETags of `genesis`, and
    `previous` naming `final.epoch`, `final.id` and `final.eTags`;
  - `final.createdAt` ≤ `firstCheckpoint.createdAt` ≤ `transition.signedAt`, and whenever `PolicyIdOf` or
    `keyStatementDigest` changes between `basis` and `next`, `firstCheckpoint.createdAt` MUST equal
    `transition.signedAt`;
  - `firstCheckpoint` MUST carry valid `roamingNetworkOperator` signatures of at least
    `next.requiredConsensus` holders under the `profiles` of the ending epoch and, separately, under
    `final.next.profiles`, and MUST NOT carry any signature in an algorithm neither profile accepts (11.3).
  The resulting context is in `final.next` with `epochStartedAt = firstCheckpoint.createdAt`.

### 13.4 Signed trust and witness discovery lists

Scanning a QR code per roaming network (8.6) and configuring witness keys manually (10.2, 14.6) does not scale across
dozens of regional networks and independent witnesses, while a mandatory global root CA would reintroduce a single
political point of control. A **signed trust and witness discovery list** (`trustList/v1`) lets an optional curator —
such as a national access point, metrology authority, consumer association or enterprise fleet operator — publish a
quorum-signed, sequenced bundle of roaming-network trust anchors and independent witnesses that applications **review
and selectively import** into local trust.

**Curator anchor** (`TrustListCuratorAnchor`, pinned locally by the verifier):

```json
{ "@context": "https://open.charging.cloud/contexts/wwcp/trustListCuratorAnchor/v1",
  "issuerId": "DE-NAP",
  "urls": [ "https://nap.example.de/poi/trustLists/DE-NAP" ],
  "holders": [ [ "<@id>", "…" ], [ "<@id>" ] ],
  "minConsensus": 2,
  "name": { "en": "German National Access Point" } }
```

- `issuerId` is a publication identifier (14.6);
  `holders` holds `1..32` holder entries of `1..8` distinct 64-digit lowercase hexadecimal identity-key `@id`s (no `@id`
  twice across holders); `minConsensus` (`1` when omitted) is in `1..holders.length`; `urls` (optional) holds `1..8`
  public HTTPS URLs (14.6), distinct once normalized (13.3).
- **Curator fingerprint** (`curatorFingerprint`): the SHA-256, as 64 lowercase hexadecimal digits, of the canonical JSON
  of `{ "holders": [ … ], "issuerId": "…", "minConsensus": …, "urls": [ … ] }` (`urls` normalized as in 13.3,
  without trailing `/` and sorted in ordinal order, `[]` when absent).

**Representation:**

```json
{ "@context": "https://open.charging.cloud/contexts/wwcp/trustList/v1",
  "issuer": {
    "id": "DE-NAP",
    "name": { "en": "German National Access Point" },
    "url": "https://nap.example.de/poi/trustLists/DE-NAP",
    "minConsensus": 2,
    "identityKeys": [
      { "@id": "<64 hex>", "key": "<Base64 COSE_Key>", "holder": "AuthorityA" },
      { "@id": "<64 hex>", "key": "<Base64 COSE_Key>", "holder": "AuthorityB" }
    ]
  },
  "sequence": 0,
  "previous": "<64 hex digits, present iff sequence > 0>",
  "signedAt": "2026-10-17T00:00:00.000Z",
  "validUntil": "2027-10-17T00:00:00.000Z",
  "networks": [
    { "trustAnchor": { "@id": "rn1", "urls": [ "https://hub.example/poi/RNs/rn1" ],
                       "keys": [ "<@id>", "<@id>" ], "minConsensus": 2, "name": { "en": "Example" } },
      "operatorId": "DE*RNO",
      "jurisdictions": [ "DEU" ] }
  ],
  "witnesses": [
    { "id": "WITNESS-A", "organization": "Organization A", "name": { "en": "Witness A" },
      "networks": [ "rn1" ],
      "checkpointKeys": [ { "@id": "<64 hex>", "key": "<Base64 COSE_Key>" } ],
      "publicationKeys": [ { "@id": "<64 hex>", "key": "<Base64 COSE_Key>", "usages": [ "witnessPublications" ] } ],
      "clockErrorMs": 2000,
      "notBefore": "2026-01-01T00:00:00.000Z", "notAfter": "2030-01-01T00:00:00.000Z",
      "journalURL": "https://witness-a.example.org/poi/witness/journal",
      "receiptEndpoints": [ "https://witness-a.example.org/poi/witness/pricePublicationReceipts" ] }
  ],
  "signatures": [ { "algorithm": "Ed25519", "keyId": "<@id>", "value": "<Base64>" } ] }
```

- A reader MUST refuse any unknown property at the top level (`@context`, `issuer`, `sequence`, `previous`, `signedAt`,
  `validUntil`, `networks`, `witnesses`, `signatures`), on `issuer` (`id`, `name`, `url`, `minConsensus`, `identityKeys`),
  on a network entry (`trustAnchor`, `operatorId`, `jurisdictions`), on a witness entry (`id`, `organization`, `name`,
  `networks`, `checkpointKeys`, `publicationKeys`, `clockErrorMs`, `notBefore`, `notAfter`, `journalURL`,
  `receiptEndpoints`) or on a signature (`algorithm`, `keyId`, `value`), another `@context`, or an UTF-8 representation
  exceeding 2 MiB (`2,097,152` bytes).
- `issuer.id` is a publication identifier; `issuer.identityKeys` holds `1..32` distinct `POIPublicKey`s without
  `@context` or `usages` (4.1) in strictly ascending ordinal `@id` order; `issuer.minConsensus` (`1` when omitted) is in
  `1..holdersOf(issuer.identityKeys).size`; `issuer.url`, when present, MUST be a public HTTPS URL (14.6).
- `sequence` is an integer in `0 .. 2^53 − 1`; `previous` MUST be absent for `sequence == 0` and 64 lowercase hexadecimal
  digits for `sequence > 0`. `signedAt` and `validUntil` are millisecond UTC timestamps (`yyyy-MM-ddTHH:mm:ss.fffZ`) with
  `signedAt < validUntil`.
- At least one of `networks` (`1..256` entries) or `witnesses` (`1..256` entries) MUST be present (an empty array on
  either property is refused):
  - **`networks`:** strictly ascending ordinal order of `trustAnchor["@id"]`, no duplicates. Each `trustAnchor` is an
    embedded `TrustAnchor` JSON object without `@context` (8.6); `operatorId` (optional) is a non-empty publication
    identifier (`1..128` characters); `jurisdictions` (optional) holds `1..64` distinct uppercase ISO 3166-1 alpha-3
    codes (`[A-Z]{3}`) in strictly ascending ordinal order.
  - **`witnesses`:** strictly ascending ordinal order of `id`, no duplicates. `id` and `organization` are publication
    identifiers; `networks` holds `1..64` distinct non-empty network identifications (never `"*"`, trimmed) in strictly
    ascending ordinal order; at least one of `checkpointKeys` (`1..8` `POIPublicKey`s without `@context` in strictly
    ascending `@id` order, each allowing `party`, 4.1) or `publicationKeys` (`1..8` `POIPublicKey`s without `@context` in
    strictly ascending `@id` order, each allowing `witnessPublications`, 4.1) MUST be present; `clockErrorMs` is an
    integer in `0..300000`, REQUIRED when `publicationKeys` is present; `notBefore` and `notAfter` satisfy
    `notBefore < notAfter`; `journalURL` (optional) and `receiptEndpoints` (optional, `1..4` distinct entries) MUST be
    public HTTPS URLs (14.6).
- **Anti-Sybil and role separation:** across `witnesses`, one key `@id` (COSE thumbprint) MUST NOT appear under two
  different `organization` values, and no witness key `@id` MAY equal any RNO identity key `@id` listed in `networks`.
- **Content, digest and signature input:** `content` is the list object with `@context` and without `signatures`. Its
  **digest** (`listDigest`, named as `previous` by the next list) is the SHA-256 of the canonical JSON of `content`, as
  64 lowercase hexadecimal digits. `signatures` holds `1..32` signatures with distinct `keyId`s; each signature input is
  the canonical JSON of `content` with `"algorithm"` and `"keyId"` added.
- **Verification** against a `TrustListCuratorAnchor` and `{ at, previous? }`, `at` the time the list is verified at,
  which a verifier MUST give (the current time, or the time of the evidence it checks):
  - `list.issuer.id == anchor.issuerId`, and `list.signedAt` ≤ `at` ≤ `list.validUntil`;
  - every signature whose `keyId` appears in `list.issuer.identityKeys` MUST verify with that key and that key MUST be
    valid at `list.signedAt` (signatures by unknown keys are passed over so rotated curator keys do not break older
    pinned anchors, as in 8.6);
  - trusted keys appearing in `list.issuer.identityKeys` MUST NOT merge two distinct holder entries of `anchor.holders`
    under one `holder` name, and distinct trusted holder entries signing `list` MUST reach
    `max(anchor.minConsensus, list.issuer.minConsensus)`;
  - when `previous` (`{ issuerId, sequence, digest, signedAt }`) is supplied, `previous.issuerId == list.issuer.id`,
    `list.sequence == previous.sequence + 1`, `list.previous == previous.digest` and `list.signedAt` ≥
    `previous.signedAt`. An application that accepted a list of the same curator before MUST supply the state of the
    last one it accepted as `previous`, so that an older or forked list is refused.
- **Review-before-trust import and policy materialization:** parsing or verifying a `TrustList` grants **no** trust to
  any network or witness. An application first computes a **review proposal** (`reviewTrustList` /
  `TrustListReview.Create`) against its existing local trust, exposing `listDigest`, `curatorFingerprint`, each network's
  `PolicyIdOf` fingerprint (13.3) with diff status (`"new"`, `"unchanged"`, `"updated"`, or `"quorum-downgrade-warning"`
  when `minConsensus` decreases or no holder overlaps), and each witness's canonical SHA-256 `witnessFingerprint` with
  diff status (`"new"`, `"unchanged"`, `"updated"`, or `"organization-conflict-warning"` when an existing witness ID
  changes `organization` or shares a key thumbprint with another local organization). Only an explicit caller selection
  (`approvedNetworkIds`, `approvedWitnessIds`; empty by default, refusing warning entries unless `allowWarnings` is
  `true`) materializes local `TrustAnchor`s, checkpoint `TrustedWitness` sets (10.2, 14.2, 14.11) and per-network
  `WitnessPublicationPolicy` objects (14.6).
- `POI_API` MAY serve curator-signed discovery lists at `GET ~/trustLists` (`{ "trustLists": [ … ] }`) and
  `GET ~/trustLists/{issuerId}`.

### 13.5 Open points

1. **Longer transition chains:** `sequence` is bounded to `0..31`; compacting older transitions into a
   fresh baseline anchor is the application's choice.
2. **Local observation journals:** monotonic head tracking, persistent fork/gap memory across packets, its compacted
   archives and the comparison of several servers (`compareObservedVersions`, `compactObservedVersions` and
   `compareChargingStation` of WWCP_POI.TS) remain local application state rather than wire objects. Agreement of
   several servers proves neither that a version is the latest one nor that their operators are independent.


## 14. Session, meter and price publication verification

Sections 8, 10 and 12 specify how a roaming network proves a charging station, its commits, its offers and
its price statements. This section specifies the envelopes and verification rules by which a verifier - such
as transparency software or a driver's app - binds measurement keys (14.1, 14.2), CPO document keys (14.3),
session prices (14.4, 14.5), independent pre-start price publication receipts (14.6), charging tariff offers
(14.7), deterministic session cost calculations (14.8) and privacy-preserving customer consent receipts
(14.9) to a concrete charging session or EVSE.

### 14.1 Meter-key binding

Given a current `TrustContext` (13.1), a `ChargingStationProof` (8.4) and a request
`{ evseId, meterSerialNumber, meterId?, keyId?, keyFormat, meterSource?, signatureMethod?, trustedCertificates?, requireCertificateChain?, acceptedCertificateAlgorithms? }`,
a verifier binds a single measurement public key to the EVSE without searching unrelated meters, falling back across
meter sources or party keys, or trying keys until a signature verifies:

- The proof MUST verify for `evseId` under `context` with `station.verification.validUntil` ≥
  `context.evaluatedAt`.
- **Measurement-signer selection** (`meterSource`, `"evse-meter"` by default; an unknown value MUST be refused, and a
  verifier MUST NOT fall back from one source to another):
  - **`"evse-meter"`:** the proven EVSE `evseId` MUST embed an `energyMeter` object directly (`missing-meter`
    otherwise). `meterSerialNumber` MUST NOT be empty or whitespace only, MUST equal `energyMeter.serialNumber`
    ordinally, and `meterId`, if given, MUST equal `energyMeter["@id"]` ordinally (`identity-mismatch` otherwise).
  - **`"station-meter"`:** `station.chargingStation` MUST supply at least one meter in `energyMeters` (`missing-meter`
    otherwise). `meterSerialNumber` MUST NOT be empty or whitespace only; filtering `station.chargingStation.energyMeters`
    to entries with a non-empty `@id`, `serialNumber == meterSerialNumber` (ordinal) and, when `meterId` is given,
    `@id == meterId` (ordinal) MUST leave **1** meter (`0` → `identity-mismatch`, more than `1` → `ambiguous-key`).
  - **`"charging-station"`:** `station.chargingStation` signs measurements itself and MUST supply a non-empty
    `publicKeys` or `signatureMethods` array (`missing-meter` otherwise). `meterSerialNumber` MUST NOT be empty or
    whitespace only, MUST equal `station.chargingStation.serialNumber` ordinally, and `meterId`, if given, MUST equal
    `station.chargingStation["@id"]` ordinally (`identity-mismatch` otherwise), binding
    `meterId = station.chargingStation["@id"]`.
- **Signature format binding** (`signatureMethod?`): the selected meter's or station's `signatureMethods` are normalized
  to canonical predefined spellings (`OCMF`, `EDL40`, `AlfenCrypt01`, `AlfenCrypt03`, `ChargePointCrypt01`, `EMHCrypt01`,
  `MennekesCrypt01`, `PCDF` case-insensitively, or trimmed text otherwise). When `signatureMethod` is requested, it MUST
  NOT be empty or whitespace only and MUST match one of the selected entity's declared `signatureMethods`
  case-insensitively (`unsupported-signature-method` otherwise).
- Filtering the selected entity's `publicKeys` by `keyId` (when given) MUST leave **1** key (`ambiguous-key`
  otherwise).
- `keyFormat` MUST be given explicitly (`"spki-der"` or `"cose-key"`; a 64-character hex `@id` never
  selects its derivation scheme):
  - **`spki-der`:** `key` is canonical Base64 of a strict DER `SubjectPublicKeyInfo` with no trailing bytes and `0`
    unused bit-string pad bits, and `@id` MUST equal the lowercase hex SHA-256 of the DER bytes (`idScheme`:
    `"sha256-spki"`):
    - **COSE `EC2` prime curves** (`id-ecPublicKey` `1.2.840.10045.2.1` with named curve `1.2.840.10045.3.1.7`
      `secp256r1`, `1.3.132.0.34` `secp384r1`, `1.3.132.0.35` `secp521r1`, `1.3.132.0.10` `secp256k1`,
      `1.3.36.3.3.2.8.1.1.7` `brainpoolP256r1`, `1.3.36.3.3.2.8.1.1.9` `brainpoolP320r1`, `1.3.36.3.3.2.8.1.1.11`
      `brainpoolP384r1` or `1.3.36.3.3.2.8.1.1.13` `brainpoolP512r1`, COSE curves `1, 2, 3, 8, 256, 257, 258, 259`),
      whose public key bit string is a valid uncompressed (`0x04 || X || Y`) or compressed (`0x02`/`0x03 || X`) point
      on the curve (`algorithm`: `"ECDSA-<curve>"`);
    - **Non-COSE metrology `EC` prime curves** (`id-ecPublicKey` `1.2.840.10045.2.1` with named curve
      `1.2.840.10045.3.1.1` `secp192r1`, `1.3.132.0.31` `secp192k1`, `1.3.132.0.33` `secp224r1`, `1.3.132.0.32`
      `secp224k1`, `1.3.36.3.3.2.8.1.1.8` `brainpoolP256t1`, `1.3.36.3.3.2.8.1.1.10` `brainpoolP320t1`,
      `1.3.36.3.3.2.8.1.1.12` `brainpoolP384t1` or `1.3.36.3.3.2.8.1.1.14` `brainpoolP512t1`), whose public key bit
      string is a valid uncompressed or compressed point on the curve (`algorithm`: `"ECDSA-<curve>"`);
    - **Edwards curves** (`1.3.101.112` `Ed25519` of 32 bytes, `1.3.101.113` `Ed448` of 57 bytes, COSE curves `6, 7`),
      with absent algorithm parameters and a valid non-small-order public key (`algorithm`: `"EdDSA-Ed25519"`,
      `"EdDSA-Ed448"`);
    - **ML-DSA** (`2.16.840.1.101.3.4.3.17` `"ML-DSA-44"` of 1312 bytes, `2.16.840.1.101.3.4.3.18` `"ML-DSA-65"` of
      1952 bytes, `2.16.840.1.101.3.4.3.19` `"ML-DSA-87"` of 2592 bytes), with absent algorithm parameters;
    - **Composite ML-DSA** [RFC 10073] (`1.3.6.1.5.5.7.6.39` `"MLDSA44-Ed25519-SHA512"`, `1.3.6.1.5.5.7.6.46`
      `"MLDSA65-ECDSA-P384-SHA512"`, `1.3.6.1.5.5.7.6.48` `"MLDSA65-Ed25519-SHA512"`, `1.3.6.1.5.5.7.6.49`
      `"MLDSA87-ECDSA-P384-SHA512"`, `1.3.6.1.5.5.7.6.51` `"MLDSA87-Ed448-SHAKE256"`), with absent algorithm parameters
      and a public key of exactly the ML-DSA public key of its profile (1312, 1952 or 2592 bytes) followed by its
      traditional key (32 bytes of Ed25519, an uncompressed P-384 point `0x04 || X || Y` of 97 bytes, 57 bytes of
      Ed448). The ML-DSA key MUST NOT be all zero bytes; the P-384 point MUST be uncompressed and on the curve; an
      Edwards key MUST be a canonically encoded point of prime order other than the neutral element. Otherwise the key
      is refused as `invalid-key` with "Invalid measurement key: " and "Composite SPKI requires DER, absent parameters
      and zero unused bits", "Invalid composite public key length", "Empty ML-DSA component" or "Invalid Ed25519
      component" (`P384`, `Ed448`). A composite key has no `cose-key` form, is one key of one `SubjectPublicKeyInfo`
      identified by the SHA-256 of its DER, and its components are never used on their own (`algorithm`: the name of
      its profile);
    - any other algorithm or curve OID is refused as `unsupported-key`.
  - **`cose-key`:** `key` is canonical Base64 of the deterministic CBOR of a public `COSE_Key` without private parts of
    one of the COSE-representable curves or ML-DSA parameter sets above (`EC2` on COSE curves `1, 2, 3, 8, 256..259`
    with fixed-width on-curve `x` and `y`; `OKP` on COSE curves `6, 7` with valid `x`; `AKP` with algorithm
    `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87` and exact-length `pub`; any other key type, curve, algorithm or private key
    is `unsupported-key`), and `@id` MUST equal its lowercase hex SHA-256 COSE key thumbprint [RFC 9679] (`idScheme`:
    `"sha256-cose-key-thumbprint"`).
  Any malformed encoding, hybrid/infinity/off-curve point or `@id` mismatch is refused as `invalid-key`.
- **Declared `algorithm`:** the selected key MAY name its algorithm in `algorithm`, in the names above (`"ECDSA-<curve>"`
  with the curve names above, e.g. `"ECDSA-secp256r1"` or `"ECDSA-brainpoolP256r1"`, `"EdDSA-Ed25519"`, `"EdDSA-Ed448"`,
  `"ML-DSA-44"`, `"ML-DSA-65"`, `"ML-DSA-87"`, or the name of a composite profile, e.g. `"MLDSA44-Ed25519-SHA512"`),
  compared ordinally. A writer that names it MUST use these names. When
  `algorithm` is present and is not a string equal to the algorithm of the key, a verifier MUST refuse the key as
  `invalid-key` with "The declared measurement key algorithm does not match the key", before it reads
  `certificateChain`.
- **X.509 `certificateChain` and optional CA anchoring:** when `certificateChain` is present on the selected key, it
  MUST be a non-empty array of at most **4** canonical Base64 strings of strict DER X.509 certificates, none of them
  given twice (by the SHA-256 of its DER), `certificateChain[0]` MUST carry the exact public key of `key` and allow
  `digitalSignature` (when `keyUsage` is present), every certificate MUST satisfy `notBefore` ≤ `context.evaluatedAt`
  ≤ `notAfter`, and each `certificateChain[i]` (`i < length - 1`) MUST name `certificateChain[i + 1]` as its issuer
  (RFC 5280 DN equivalence) and verify under `certificateChain[i + 1]`, which MUST be a CA
  (`basicConstraints.cA == true`, `keyCertSign` allowed when `keyUsage` is present; `invalid-key` otherwise).
  **Certificate rules** - every certificate of `certificateChain` MUST (`invalid-key` otherwise):
  - be an X.509 **v3** certificate whose `TBSCertificate.signature` equals its outer `signatureAlgorithm`, and name
    each extension at most once;
  - mark no extension critical but `basicConstraints`, `keyUsage`, `extendedKeyUsage`, `subjectAltName`,
    `subjectKeyIdentifier` and `authorityKeyIdentifier`: a verifier evaluates no other extension, so a critical
    `nameConstraints`, `policyConstraints`, `inhibitAnyPolicy`, `certificatePolicies` or any other is refused;
  - have a valid DER `basicConstraints` extension when present (`cA` absent when it is `FALSE`, its default, and `0xFF`
    when it is `TRUE`; `pathLenConstraint` absent when `cA == false`, and a non-negative integer ≤ `2^31 − 1` when
    present), and as a CA certificate `certificateChain[j]` (`j ≥ 1`) of
    `pathLenConstraint` `p`, have at most `p` certificates among `certificateChain[1..j-1]` that are not self-issued
    (issuer equal to subject; RFC 5280 6.1.4);
  - as `certificateChain[0]`, not be a CA (`basicConstraints.cA == true` is refused), and hold `anyExtendedKeyUsage`
    (`2.5.29.37.0`) in an `extendedKeyUsage` it marks critical, there being no key purpose for signing measurements; a
    non-critical `extendedKeyUsage` is not evaluated.
  **Algorithm rules** - each certificate signature verified, of `certificateChain[i]` by `certificateChain[i + 1]` and of
  `certificateChain[last]` by an issuing certificate of `trustedCertificates`, MUST be `ecdsa-with-SHA256/384/512`,
  `sha256/384/512WithRSAEncryption`, `RSASSA-PSS` of SHA-256, SHA-384 or SHA-512 with MGF1 of the same hash, `Ed25519`,
  `Ed448` or `ML-DSA-44/65/87`, made by a key whose algorithm is in `acceptedCertificateAlgorithms`, an RSA key of at
  least 2048 bits (`untrusted-certificate` otherwise). Key algorithms are named as for measurement keys above, `RSA` for
  an `rsaEncryption` or `RSASSA-PSS` key; `acceptedCertificateAlgorithms` is by default `ECDSA-secp256r1`,
  `ECDSA-secp384r1`, `ECDSA-secp521r1`, `ECDSA-brainpoolP256r1`, `ECDSA-brainpoolP384r1`, `ECDSA-brainpoolP512r1`,
  `EdDSA-Ed25519`, `EdDSA-Ed448`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` and `RSA`. These rules bind the keys signing
  certificates only; the measurement key itself keeps the algorithms above, the metrology curves included.
  **Anchoring** - when `trustedCertificates` (caller-pinned Base64 DER X.509 certificates) is non-empty or
  `requireCertificateChain` is `true`, a key without `certificateChain` is refused as `untrusted-certificate`; when
  `trustedCertificates` is empty, `certificateChain` MUST hold at least **2** certificates so that
  `certificateChain[0]` is verified under a CA certificate (`untrusted-certificate` otherwise); when
  `trustedCertificates` is non-empty, `certificateChain[last]` MUST equal a certificate in `trustedCertificates` valid
  at `context.evaluatedAt`, which is pinned and whose own signature is not verified, or be issued and signed by a valid
  CA certificate in `trustedCertificates`, which MUST satisfy the v3, single-extension and critical-extension rules
  above and whose `pathLenConstraint` MUST allow the certificates among `certificateChain[1..last]` that are not
  self-issued (`untrusted-certificate` otherwise; `certificateTrust`: `"ca-anchored"`, `"chain-verified"` or
  `"none"`). `evidence.validUntil` is capped by `min(notAfter)` across all verified chain and matched issuer
  certificates. Revocation lists and OCSP are not consulted, a verifier working offline: a measurement key or
  certificate is withdrawn by removing it from its meter or station in the roaming network, or, for historical
  evidence, by a caller's `revocations` entry for its `@id`, `canonicalId` or certificate thumbprint (14.2).
- **Normalized key:** for COSE-representable keys, the canonical public `COSE_Key` of the minimal public parameters
  alone (`EC2` curve + coordinates, `OKP` curve + `x`, `AKP` algorithm + `pub`), as Base64 deterministic CBOR
  (`encodings: ["COSE_Key", "CBOR", "base64"]`), with `canonicalId` its lowercase hex RFC 9679 SHA-256 thumbprint
  (identical for `"spki-der"` and `"cose-key"`); for non-COSE metrology `EC` curves, the canonical DER
  `SubjectPublicKeyInfo` with uncompressed point `0x04 || X || Y` as Base64
  (`encodings: ["SubjectPublicKeyInfo", "DER", "base64"]`), with `canonicalId` its lowercase hex SHA-256; for composite
  ML-DSA keys, their DER `SubjectPublicKeyInfo` as given, with `canonicalId` equal to `@id`; and
  `association: "current-snapshot"`.

### 14.2 Historical meter evidence and authorized checkpoints

```json
{ "@context": "https://open.charging.cloud/contexts/wwcp/historicalMeterEvidence/v1",
  "EVSEId": "DE*GEF*E1*1",
  "versions": [ { "chargingStationProof": { … }, "commitProof": { … },
                  "checkpoints": [ { "checkpoint": { … }, "operator": { … } } ] } ] }
```

- A reader MUST refuse unknown properties on the envelope (`@context`, `EVSEId`, `versions`), on a version
  entry (`chargingStationProof`, `commitProof`, `checkpoints`) and on a checkpoint entry (`checkpoint`,
  `operator`), another `@context`, or an empty `versions` array.
- **Caller policy** (`HistoricalPolicy`, never read from the evidence): `witnesses` (`[{ "witness", "key" }]`),
  `requiredWitnesses` (integer ≥ `0`, `0` by default), `requirePublication` (`false` by default) and
  `revocations` (`[{ "keyId", "invalidFrom" }]`). Ordinary key expiry does not invalidate a historical
  signature made while the key was valid; a compromise entry excludes signatures and measurement-key uses
  at timestamps `t` ≥ `invalidFrom`.

**Authorized checkpoint verification** (`verifyAuthorizedCheckpoint`, shared with 13.3 and 14.5) under a
current `TrustContext` or `HistoricalTrustContext` (`current`), a `checkpoint` (10.1), its historical
`operator` JSON and `policy`:

- `checkpoint.roamingNetworkId == current.roamingNetworkId`, `checkpoint.createdAt` ≤ `current.evaluatedAt`,
  and `checkpoint.epoch` MUST be among `current.epochs`.
- Starting from `required = authorityAt(checkpoint.createdAt)?.requiredConsensus ?? current.requiredConsensus`,
  each signature of `checkpoint.signatures` is skipped (neither counted nor fatal) when its algorithm is not
  accepted by the epoch's `profiles`, `signedAt < checkpoint.createdAt`, `signedAt > current.evaluatedAt`,
  `keyId` is compromised at `signedAt`, or signature verification fails:
  - for `role == "roamingNetworkOperator"`, the verifier evaluates the historical operator context of
    `operator` at `signature.signedAt` (13.2), raises `required` to `max(required, context.requiredConsensus)`,
    and counts the holder when the signing key is certified for `party` by a trusted identity key of its
    holder that was not compromised at `signature.signedAt`;
  - for `role == "witness"`, the verifier matches `(signer, keyId)` in `policy.witnesses`, requires the key
    to be valid at `signature.signedAt` and allowed to sign `party`, and counts each witness and each witness
    key at most once.
- The checkpoint is refused unless counted RNO holders ≥ `required` and counted witnesses ≥
  `requiredWitnesses`.

**Measurement-time verification** for
`{ evseId, meterSerialNumber, measurementTimes, keyFormat, meterId?, keyId?, meterSource?, signatureMethod?, trustedCertificates?, requireCertificateChain? }`:

- `evidence.EVSEId` MUST equal `evseId`, and the deduplicated `measurementTimes` MUST be non-empty with no
  timestamp after `current.evaluatedAt`.
- For each measurement timestamp `t`, a version matches when its `chargingStationProof` verifies under the
  historical operator context at `t` (13.2), binds the meter key at `t` (14.1, including `meterSource`,
  `signatureMethod`, `certificateChain` temporal validity at `t` and any caller `trustedCertificates` /
  `requireCertificateChain` / `acceptedCertificateAlgorithms`), still reaches `context.requiredConsensus` after excluding attestations whose signing key
  or certifying identity key was compromised at `attestation.signedAt`, and none of `key.id`, `key.canonicalId` or
  `key.certificateThumbprints` is compromised at `t`.
- Verification MUST fail if no version matches `t`, or if matching versions bind more than one
  `(meterSource, meterId, canonicalId)`. Where several versions bind the same key, the one with the ordinally lowest
  `commitId` is taken, with `association: "historical-attestation"`.
- For each used version: without `commitProof`, verification MUST fail if `version.checkpoints` is non-empty,
  `requirePublication` is `true`, or `requiredWitnesses` > `0`, and otherwise records `publication:
  "missing"`. With `commitProof`, its checkpoint MUST be present in `version.checkpoints`, MUST NOT conflict
  with another used checkpoint at the same `epoch:sequence`, MUST verify as an authorized checkpoint, and
  `commitProof` MUST prove the station proof's `commitId` and `effectiveTree` ETag in that checkpoint (10.4),
  recording `"witnessed-checkpoint"` when `witnessedBy` is non-empty and `"rno-checkpoint"` otherwise
  (`timeBasis: "signed-measurement-timestamps"`, `independentTime: "not-proven"`, `latestVersion:
  "not-proven"`).

### 14.3 CPO charging document keys

To verify charge transparency records signed by a charging station operator outside the history (4.1),
`verifyChargingDocumentKeys` takes a current or historical trust authority `current`, a `ChargingStationProof`
and `{ evseId, operatorId, at }`:

- `at` MUST NOT be after `current.evaluatedAt`; the proof MUST verify for `evseId` under the historical
  operator context at `at` (13.2), and `station.operator["@id"]` MUST equal `operatorId`.
- Every signing key of `station.operatorSigningKeys` valid at `at` that may sign `chargeTransparencyRecords`
  (naming `chargeTransparencyRecords` or no `usages`, 4.1) is normalized to Base64 of its deterministic CBOR
  `COSE_Key` (`encodings: ["COSE_Key", "CBOR", "base64"]`, `keyUsage: ["signCTRs"]`), with `algorithm`
  `"ECDSA-secp256r1"`, `"ECDSA-secp384r1"`, `"ECDSA-secp521r1"`, `"EdDSA-Ed25519"`, `"EdDSA-Ed448"` or
  `"ECDSA-secp256k1"` for COSE curves `1, 2, 3, 6, 7, 8`, or the key's COSE algorithm name (e.g.
  `"ML-DSA-65"`) where it has no curve; an unknown curve or algorithm, or an empty set of authorized keys,
  MUST be refused. Keys embedded inside an external document itself grant no authority.

### 14.4 Session price agreements and gross-rate profiles

A **session price agreement** is a signed assertion by the charging station operator selecting one tariff and
one price statement (section 12) for a concrete session start measurement; it is not evidence of customer
consent:

```json
{ "@context": "https://open.charging.cloud/contexts/wwcp/sessionPriceAgreement/v1",
  "roamingNetworkId": "rn1", "EVSEId": "DE*GEF*E1*1", "meterSerialNumber": "DCM-2026-001-1",
  "chargingStarted": "2026-06-01T10:00:00.000Z", "startDocumentSHA256": "<64 hex digits>",
  "chargingMode": "adhoc", "chargingTariffId": "DE*GEF*T_DC", "priceStatementDigest": "<64 hex digits>",
  "priceBinding": "fixed-at-start", "pricingProfile": "chargy-gross-rates/v1",
  "role": "chargingStationOperator", "signer": "DE*GEF", "signedAt": "2026-06-01T10:01:00.000Z",
  "algorithm": "Ed25519", "keyId": "<@id>", "value": "<Base64>" }
```

- A reader MUST refuse any other property, another `@context`, a `role` other than
  `"chargingStationOperator"`, non-string fields, timestamps not written as in 5.4, or a
  `startDocumentSHA256` or `priceStatementDigest` that is not 64 lowercase hexadecimal digits.
  `startDocumentSHA256` is the SHA-256 of the exact original signed start measurement document bytes.
- **Signature:** the signature input is the canonical JSON of the object without `value` (`@context`
  included). Against a verified charging station, `roamingNetworkId` and `signer` MUST match the station's
  network and operator, `keyId` MUST name a signing key of that operator in the station proof valid at both
  `signedAt` and `chargingStarted` that may sign `priceStatements` (4.1), and `algorithm` and `value` MUST
  verify as in section 4.
- **Gross-rate profiles:**
  - `"chargy-gross-rates/v1"` (`chargingMode: "adhoc"`): unconditional gross rates paid ad hoc to the CPO;
  - `"chargy-contract-gross-rates/v1"` (`chargingMode: "contract"`): the same unconditional gross rates a
    CPO charges an e-mobility provider for a contract session (not what the provider charges its customer).
  An element list matches these profiles ONLY when it has **1** element, no property other than
  `priceComponents` and an absent or empty `restrictions`, and a non-empty `priceComponents` array whose
  entries contain only `type`, a non-negative `price` (kept with its exact decimal text) and `stepSize`:
  `ENERGY` (`energyPerKWh`) and `TIME` (`timePerHour`) each with an integer `stepSize` from `1` to
  `2^53 − 1`, the highest integer every JSON reader holds exactly, `FLAT` (`flatFee`) without `stepSize` (as a
  `FLAT` component has none), each of the three types at most once, and
  no other component type or `vat`.

### 14.5 Session price evidence

```json
{ "@context": "https://open.charging.cloud/contexts/wwcp/sessionPriceEvidence/v1",
  "EVSEId": "DE*GEF*E1*1", "chargingStationProof": { … }, "priceStatements": [ … ],
  "agreement": { … }, "priceStatementProofs": [ … ],
  "checkpoints": [ { "checkpoint": { … }, "operator": { … } } ],
  "publicationReceipts": [ … ], "witnessCandidates": [ … ], "consentReceipt": { … } }
```

- A reader MUST refuse unknown properties, another `@context`, more than `64` `publicationReceipts` or more
  than `32` `witnessCandidates` (untrusted recommendations that grant no authority).
- Given `{ evseId, meterSerialNumber, chargingStarted, startDocumentSHA256 }`, `chargingStarted` ≤
  `current.evaluatedAt` and `evidence.EVSEId == evseId`, the verifier first verifies `chargingStationProof`
  for `evseId` under the historical operator context at `chargingStarted` (13.2; hard failure if invalid),
  and then establishes separate verdicts:
  - **`signatures`** (`"valid" | "invalid" | "missing"`): `"missing"` when `priceStatements` is empty;
    `"invalid"` if any statement fails to parse, belongs to another network or operator, fails CPO signature
    verification, has `signedAt > current.evaluatedAt`, uses a key compromised at `signedAt`, or fails
    active-price resolution at `chargingStarted` (12.4). `chainGaps` is `true` when any supplied statement
    with `sequence > 0` lacks its predecessor (`previous`) among the supplied statements.
  - **`agreement`** (`"valid" | "invalid" | "missing"`) and **`applicability`** (`"bound" | "unbound" |
    "missing" | "invalid" | "ambiguous" | "unsupported"`): when `agreement` is present, it MUST parse and
    verify (14.4), match `(evseId, meterSerialNumber, chargingStarted, startDocumentSHA256)`, have
    `signedAt` ≤ `current.evaluatedAt` and use no key compromised at `signedAt` (else `agreement: "invalid"`,
    `applicability: "invalid"`). Active statement prices naming a tariff in `station.tariffs[evseId]` -
    filtered to `(agreement.priceStatementDigest, agreement.chargingTariffId)` when `agreement` is present -
    MUST leave **1** candidate (`0` → `"missing"`, more than `1` → `"ambiguous"`). Without `agreement`,
    `applicability` is `"unbound"`; with `agreement`, `"bound"` when `priceBinding == "fixed-at-start"`,
    `pricingProfile` matches `chargingMode` and the selected elements satisfy the gross-rate profile (14.4),
    and `"unsupported"` otherwise (`rates` omitted unless `pricingProfile` is one of the two gross-rate
    profiles).
  - **`publication`** (`"valid" | "invalid" | "missing" | "incomplete"`): when `priceStatementProofs` or
    `checkpoints` is non-empty, every entry of `checkpoints` and optional `relatedCheckpoints` MUST verify
    as an authorized checkpoint (14.2), no two checkpoints at the same `epoch:sequence` MAY have different
    `@id`s, and every entry of `priceStatementProofs` MUST reference a supplied checkpoint, match a supplied
    statement, verify its CPO signature and verify its Merkle inclusion in that checkpoint (12.3). For each
    proof of the selected statement, if `priceStatement.after` is set, the named checkpoint `after` MUST be
    among `checkpoints` (`"incomplete"` when absent), in the same epoch with `after.sequence <
    checkpoint.sequence`, and `checkpoints` MUST contain the unbroken sequential checkpoint line from `after`
    to `checkpoint` (each `sequence` + 1, `previousId` naming the one before, `revision` strictly increasing).
  - **`publicationBeforeStart`**: verified per 14.6 over `publicationReceipts`, passing the checkpoints
    proven to include the selected statement when `publication == "valid"` (none otherwise), and excluding
    every identity and signing key thumbprint and every `@id` of the CPO and of the RNOs in the station
    proof and `checkpoints`.
  - **`customerConsent`**: `"not-proven"` when `consentReceipt` is absent; when `consentReceipt` is given
    alongside a selected price, verified per 14.9 against the station, the selected `tariff` and
    `priceStatement`, optional `agreement.chargingMode`, optional caller `consentPolicy`, `policy.revocations`
    and the excluded RNO/CPO key thumbprints, yielding `"bilateral-receipt-verified"`,
    `"driver-pinned-receipt-verified"` or `"invalid"`.
  - **`latestOrSoleOffer`**: `"not-proven"`.

### 14.6 Independent price publication policies and receipts

Checkpoint inclusion (12.3, 14.5) proves that a price statement entered the witnessed history before a
checkpoint, not that it was publicly retrievable before charging began. Independent publication witnesses
fetch prices from public HTTPS endpoints and sign **price publication receipts**.

- **Publication identifier:** a string of `1` to `512` characters, counted in UTF-16 code units. It MUST NOT contain
  control characters, `U+0000` to `U+001F` and `U+007F` to `U+009F`, and MUST NOT begin or end with white space: a
  character with the Unicode property `White_Space`, or `U+FEFF`. An identifier that does is refused, not trimmed.
- **Public source URL:** an absolute `https` URL of at most `2,048` characters, written with `https://`,
  without credentials (`userinfo`), a `#` fragment, a percent-encoded host or a `\`, whose normalized host
  (13.3) contains a `.` and is neither `localhost`, `*.localhost`, `*.local`, an IPv6 literal nor an IPv4
  address in any spelling. A host whose last label is a number, decimal or hexadecimal after `0x`, is an IPv4
  address or none, and refused. A dot at the end of the host is left out of these checks, so that `127.0.0.1.`
  and `localhost.` are refused as well. Syntax checks do not replace network-layer SSRF filtering when fetching.

**Witness publication policy** (supplied exclusively by local verifier configuration; parsing a candidate
grants no trust):

```json
{ "@context": "https://open.charging.cloud/contexts/wwcp/witnessPublicationPolicy/v1",
  "requiredOrganizations": 2,
  "witnesses": [ { "id": "WITNESS-A", "organization": "Organization A",
                   "role": "price-publication-and-time", "networks": [ "rn1" ],
                   "keys": [ { "@id": "…", "key": "…", "usages": [ "witnessPublications" ] } ],
                   "notBefore": "2026-01-01T00:00:00.000Z", "notAfter": "2030-01-01T00:00:00.000Z",
                   "clockErrorMs": 2000, "endpoints": [ "https://witness-a.example/receipts" ] } ] }
```

- Exact top-level properties `@context`, `requiredOrganizations` (integer `1..16`) and `witnesses` (`0..32`
  entries; canonical JSON of the policy at most 1 MiB, `1,048,576` bytes).
- Each witness entry has the exact properties `id` (unique publication identifier), `organization`
  (publication identifier), `role` (`"price-publication-and-time"`), `networks` (`1..32` distinct non-empty
  strings, never `"*"`), `keys` (`1..8` distinct `POIPublicKey`s that may sign `witnessPublications`, 4.1;
  one COSE key thumbprint MUST NOT appear under two different `organization` values), `notBefore` and
  `notAfter` (timestamps as section 2 writes them, `notAfter > notBefore`), `clockErrorMs` (integer `0..300000`, at
  most 5 minutes) and `endpoints` (`0..4` public source URLs).

**Price publication receipt:**

```json
{ "@context": "https://open.charging.cloud/contexts/wwcp/pricePublicationReceipt/v1",
  "assertion": "public-price-retrieval", "roamingNetworkId": "rn1", "EVSEId": "DE*GEF*E1*1",
  "priceStatementDigest": "<64 hex digits>", "priceStatementSHA256": "<64 hex digits>",
  "tariffSHA256": "<64 hex digits>", "checkpointId": "<64, 96 or 128 hex digits>",
  "witnessId": "WITNESS-A", "publicSourceURL": "https://hub.example/poi/RNs/rn1/EVSEs/DE*GEF*E1*1/priceStatements",
  "observedAt": "2026-06-01T09:59:20.000Z", "signedAt": "2026-06-01T09:59:21.000Z",
  "algorithm": "Ed25519", "keyId": "<@id>", "value": "<Base64>" }
```

- Exact properties as shown; `roamingNetworkId`, `EVSEId`, `witnessId`, `algorithm` and `keyId` MUST be
  publication identifiers, `value` a string of `1..131072` characters, `publicSourceURL` a public source URL,
  and `observedAt` ≤ `signedAt` ≤ `observedAt + 60 s` (signed within one minute of observation), both timestamps as
  section 2 writes them. A timestamp written otherwise, e.g. without milliseconds or with an offset, MUST be refused,
  here and in the policy: it is signed as text.
- **Offer hashes:** because `priceStatementDigest` (12.1) omits `value` and would match an unsigned draft, a
  receipt additionally binds `priceStatementSHA256`, the SHA-256 of the canonical JSON of the complete
  original CPO-signed `PriceStatement` JSON (`value` included), and `tariffSHA256`, the SHA-256 of the
  canonical JSON of the complete selected `ChargingTariff` (`currency` included), both as 64 lowercase
  hexadecimal digits.
- **Signature and digest:** the signature input is the canonical JSON of the receipt without `value`. The
  receipt's **digest** is the SHA-256 of the canonical JSON of the complete receipt (`value` included), as
  64 lowercase hexadecimal digits.

**Verification** (`verifyPricePublication`) for `{ roamingNetworkId, evseId, statement, tariff, checkpoints,
chargingStarted, now }` (`chargingStarted` ≤ `now`, at most `64` receipts):

- A receipt that fails to parse is recorded as `"invalid"`.
- If `policy` has no witness `witnessId` whose `networks` contain `roamingNetworkId`, the receipt is
  recorded as `"untrusted"`.
- Otherwise the receipt is `"invalid"` unless: `keyId` is among `witness.keys`; neither `witness.id`,
  `witness.organization` nor the key's COSE thumbprint is in the excluded RNO/CPO sets; with
  `lower = observedAt − clockErrorMs` and `upper = signedAt + clockErrorMs`, `lower` ≥ `witness.notBefore`,
  `upper` < `witness.notAfter`, and `key` is valid at both `lower` and `upper`; `signedAt` ≤ `now`;
  `roamingNetworkId`, `EVSEId`, `priceStatementDigest`, `priceStatementSHA256` and `tariffSHA256` match the
  selected offer; `checkpointId` names one of `checkpoints` with `checkpoint.createdAt` ≤ `observedAt +
  clockErrorMs` and `statement.signedAt` ≤ `observedAt + clockErrorMs`; and `value` verifies with `key`.
- A valid receipt with `upper` ≥ `chargingStarted` is recorded as `"after-start"` (`signedAt + clockErrorMs`
  MUST be strictly before `chargingStarted`); one whose `witness.organization` was counted already as
  `"duplicate-organization"` (several keys or witness IDs of one organization count once); otherwise as
  `"counted"`.
- With `requiredOrganizations = policy?.requiredOrganizations ?? 2`, the overall status is
  `"witnessed-before-signed-start"` when at least `requiredOrganizations` distinct organizations are
  `"counted"`, else `"invalid"` when any receipt is `"invalid"`, else `"not-proven"` (`timeBasis:
  "trusted-witness-clocks-versus-signed-start"`, `actualStartTime: "not-independently-proven"`).

### 14.7 Charging tariff offer verification

Given a `TrustAnchor` or `TrustContext` (`basis`), an offer proof (8.4) and `{ evseId, eMobilityProviderId?,
at? }`, `verifyChargingTariffOffers` (`VerifiedChargingTariffOffers.TryVerify` of WWCP_POI3) verifies both
which offers cover `evseId` and that no higher-precedence or additional offer of the queried party was
withheld:

- `evseId` MUST parse as an `EVSE_Id`, and `eMobilityProviderId`, if given, as an `EMobilityProvider_Id`. The
  proof MUST verify against `basis` at `at` (`basis.evaluatedAt` for a `TrustContext`, `at ?? now` for a
  `TrustAnchor`).
- In `proof.roamingNetwork`, exactly one charging station with `EVSEs` complete MUST contain an EVSE matching
  `evseId` under its operator (`operatorId == evseId.operatorId`). If its charging pool names a `timeZone`,
  the reader MUST resolve it as a region IANA time zone (9.4; refusing unknown or invalid names rather than
  falling back to UTC); without one, `UTC` applies. Every `chargingTariffId` of the proven EVSE MUST be given
  in `operator.chargingTariffs`.
- **Completeness of operator offers:** `GivesCompletely(operator, "chargingTariffOffers")` MUST hold on the
  raw proof node, every offer in it MUST parse as an operator offer naming no other operator, no two offers
  covering `evseId` MAY overlap in `timeZone` (9.4), and every group ID named by an offer of the operator MUST
  be given in the operator's `EVSEGroups`, `chargingStationGroups` or `chargingPoolGroups`.
- **Completeness of provider offers and weak group references:** every party and group given in the proof MUST
  carry a valid identification in strictly ascending ordinal `@id` order within its array, with group prefixes
  matching their owner (and operator group members belonging to that operator). When `eMobilityProviderId` is
  given:
  - if no entry in `eMobilityProviders` matches `eMobilityProviderId`, the proof MUST prove its absence:
    either `GivesCompletely(roamingNetwork, "eMobilityProviders")` holds, or `eMobilityProviders` is partial
    and for each of the three canonical spellings `s` in `["CC*PPP", "CC-PPP", "CCPPP"]` its `@leaves` contain
    `@index == 0` with `s < leaf.id`, `@index == @size - 1` with `leaf.id < s`, or adjacent `@index` `i` and
    `i + 1` with `leaf_i.id < s < leaf_{i+1}.id`;
  - if a matching `provider` is given, `GivesCompletely(provider, "chargingTariffOffers")` MUST hold, every
    offer in it MUST parse as a provider offer (naming neither `sessions` nor `eMobilityProviderIds`), and for
    every group ID `g` (of kind `K` and party prefix `X`) named by any offer of `provider`: either `g` is
    given as a group in the proof (which uniquely determines its members, 9.3), or its absence from every
    party whose group could cover `evseId` is proven - where `X == operatorId`, `GivesCompletely(operator, K)`
    MUST hold without `g`, and on `eMobilityProviders`, either a provider `Q` of prefix `X` is given with
    `GivesCompletely(Q, K)` without `g`, or no provider of prefix `X` exists by the bounding-leaf rule above.
- **Covering and applicable offers at `at`:** an offer covers `evseId` as in 9.4 (naming `operatorId`, or a
  proven group containing `evseId`, `chargingStationId` or `chargingPoolId`; groups proven absent are left
  out), and applies at `at` when `notBefore` ≤ `at` ≤ `notAfter` and `IsOpenAt(at, timeZone)` holds. All
  covering offers of the operator that apply at `at` are returned in ordinal `@id` order
  (`operatorApplicableOffers`); of the provider's covering offers that apply at `at`, the single winner under
  `Precedes` (later `notBefore`, then ordinally lower `@id`, 9.4) is returned as `providerApplicableOffer`
  (`applicableOffers` concatenating both, `exhaustionStatus: "not-proven"`, `sessionEligibility:
  "not-proven"`).

### 14.8 Deterministic session cost calculation

The gross-rate profiles of 14.4 (`"chargy-gross-rates/v1"` and `"chargy-contract-gross-rates/v1"`) apply
only to a single unrestricted element of `ENERGY`, `FLAT` and `TIME` without `vat`. Profile
`"wwcp-poi-tariff-calculation/v1"` (`ChargingSessionCost.TryCalculate` of WWCP_POI3,
`calculateChargingSessionCost` of WWCP_POI.TS) evaluates arbitrary effective `ChargingTariff`s,
`PriceStatement` element overrides and `ChargingTariffOffer`s (`chargingTariff` or `discount`) deterministically
across implementations:

- **Inputs:**
  - `periods` (`1..1024` entries): ordered session periods `{ startTimestamp, endTimestamp, energyKWh?, mode?,
    powerW?, currentA? }`, with timestamps as in 5.4 (`startTimestamp` ≤ `endTimestamp`, `endTimestamp −
    startTimestamp` ≤ `366` days), `mode` one of `"charging"` (default), `"parking"`, `"reservation"` or
    `"reservationExpires"`, `energyKWh` a non-negative decimal (`0` when `mode != "charging"`), and optional
    non-negative decimals `powerW` (in W) and `currentA` (in A). Either `periods` consists of a single
    `"reservationExpires"` period, or optional contiguous `"reservation"` periods precede contiguous
    `"charging"`/`"parking"` periods (`period[i].endTimestamp == period[i + 1].startTimestamp`, and the last
    `"reservation"` period's `endTimestamp` ≤ the first `"charging"`/`"parking"` period's `startTimestamp`).
    Two signed meter readings `(t_0, E_0)` and `(t_1, E_1)` form the single period
    `{ startTimestamp: t_0, endTimestamp: t_1, energyKWh: E_1 − E_0, mode: "charging" }`.
  - `timeZone` (optional): a region IANA time zone of the EVSE's charging pool (9.4; invalid or unknown names
    MUST be refused; absent means `UTC`).
  - `tariff` (optional): a complete effective `ChargingTariff` (`currency`, non-empty `elements`, optional
    `minPrice`, `maxPrice`, `validFrom`, `validUntil`), optionally accompanied by `priceStatementElements`
    (non-empty `ChargingTariffElement[]` from a verified `PriceStatement`, 12.1, replacing `tariff.elements`
    while keeping `tariff`'s `currency`, `minPrice`, `maxPrice` and validity).
  - `offer` (optional): a `ChargingTariffOffer` (`chargingTariff` or `discount`). At least one of `tariff` and
    `offer.chargingTariff` MUST be given; when both `tariff` and `offer.chargingTariff` are given, their
    `currency` MUST match. An `offer` carrying `discount` requires `tariff`.
- **Offer and tariff validity on slices:** let `sessionStart` be the `startTimestamp` of the first
  non-`"reservation"` period (or of `periods[0]` when all periods are `"reservation"`). On a positive-duration
  slice `[sStart, sEnd)` (`sStart < sEnd`), `offer` applies throughout the slice when `offer != null`,
  `notBefore == null || sStart >= notBefore`, `notAfter == null || sStart < notAfter` and
  `IsOpenAt(sStart, timeZone)` (9.4); on a zero-duration period (`pStart == pEnd`), when
  `offer.AppliesAt(pStart, timeZone)` holds. On any slice where `offer` does not apply (or carries `discount`),
  `tariff` MUST be present, and the session MUST begin within its validity: `tariff.validFrom` ≤
  `periods[0].startTimestamp` < `tariff.validUntil`, each when given. The beginning of a `"reservation"` period counts
  too, so this is not `sessionStart`, and no start of a later slice does: a session begun within the validity is priced
  by the tariff however long it lasts and however it is cut. A session begun before `tariff.validFrom` is refused also
  when `offer` applies at its beginning and `tariff` only later. Where `offer.chargingTariff` applies on every slice,
  the validity of `tariff` is not evaluated.
- **Deterministic slicing and metrological separability:**
  - Each positive-duration period `[pStart, pEnd)` is partitioned into `K` ≥ `1` contiguous time slices at
    every UTC instant strictly inside `(pStart, pEnd)` from: `offer.notBefore`, `offer.notAfter`,
    `offer.openingTimes` (`exceptionalOpenings`, `exceptionalClosings` and local `regularOpenings` minute
    transitions), `sessionStart + minDuration` and `sessionStart + maxDuration` (exact to `100 ns` ticks;
    `minDuration`/`maxDuration` with more than `7` fractional decimal places are refused), and local `00:00`
    plus restriction `startTime`/`endTime` transitions in `timeZone` (including both UTC occurrences of an
    ambiguous DST fall-back minute and the spring-forward jump of a skipped DST minute). `0001-01-01` and `9999-12-31`
    are days as any other, also where the local date in `timeZone` is the day before or after them.
  - Each period with `dE = energyKWh * 1000 > 0` (in Wh, starting from cumulative session energy `E_0` Wh) is
    partitioned into `M` ≥ `1` contiguous energy bands `[e_m, e_{m+1})` at every `minEnergy` and `maxEnergy`
    threshold strictly inside `(E_0, E_0 + dE)`.
  - **No interpolated energy:** if `dE > 0` and for any energy band `m` the active `ENERGY` bucket `(source,
    elementIndex)` differs across the `K` time slices, calculation MUST fail (`ambiguous energy distribution`:
    an intermediate meter reading at the time/offer boundary is required). Symmetrically, if `dE > 0` and for
    any time slice `k` an active non-`ENERGY` bucket differs across the `M` energy bands, calculation MUST
    fail (`ambiguous time distribution`: an intermediate meter reading at the energy threshold is required).
  - If any candidate element for the period's `mode` specifies `minPower`/`maxPower` while `powerW` is omitted,
    or specifies `minCurrent`/`maxCurrent` while `currentA` is omitted, or if a matching element supplies an
    active `MIN_CURRENT`/`MAX_CURRENT` component while `currentA` is omitted, calculation MUST fail.
- **Element selection and bucket accumulation (OCPI first-match per dimension):**
  - On the active element list (`offer.chargingTariff.elements` with `source = "offer"` when an offer price
    applies; base elements with `discount` scaling net `price` by `(100 − percent) / 100` on reduced dimensions
    - giving `source = "offer"` on reduced dimensions and `source = "tariff"` on unreduced dimensions - when an
    offer discount applies; or unscaled base elements with `source = "tariff"` otherwise), an element's
    `restrictions` hold at `(sliceStart, cumulativeEnergyWh, period)` when:
    - `reservation` matches `period.mode` (`"RESERVATION"` iff `mode == "reservation"`, `"RESERVATION_EXPIRES"`
      iff `mode == "reservationExpires"`, absent iff `mode` is `"charging"` or `"parking"`);
    - in `timeZone` at `sliceStart`, `localDate >= startDate` and `localDate < endDate`, and for `daysOfWeek` /
      `startTime` / `endTime`: without `endTime < startTime`, `localTime >= startTime`, `localTime < endTime`
      and `localDayOfWeek ∈ daysOfWeek`; with overnight `endTime < startTime`, either `localTime >= startTime`
      with `localDayOfWeek ∈ daysOfWeek` (when `daysOfWeek` is given) or `localTime < endTime` with the
      previous calendar day's `DayOfWeek ∈ daysOfWeek` (when `daysOfWeek` is given);
    - with `elapsedSeconds = (sliceStart − sessionStart)` in exact decimal seconds, `elapsedSeconds >=
      minDuration` and `elapsedSeconds < maxDuration`;
    - `cumulativeEnergyWh >= minEnergy` and `cumulativeEnergyWh < maxEnergy`;
    - `period.powerW >= minPower` and `period.powerW < maxPower`, or, when `minPower == maxPower`,
      `period.powerW == maxPower`; `period.currentA` against `minCurrent` and `maxCurrent` alike.
  - For each applicable dimension independently (`FLAT`; `ENERGY` when `dE > 0`; `TIME` when `mode` is
    `"charging"` or `"reservation"` and slice duration > `0`; `PARKING_TIME` when `mode == "parking"` and slice
    duration > `0`; `MIN_CURRENT` and `MAX_CURRENT` when `mode == "charging"` and `period.currentA` > `0` or
    slice duration ≥ `0` with `currentA` given), the **first** matching element in `elements` that contains a
    `priceComponent` of that `type` selects its first `priceComponent` of that `type`, accumulated into bucket
    `(source, elementIndex, type)`:
    - `FLAT`: billed once (`rawQuantity = billedQuantity = 1`);
    - `ENERGY`: `rawQuantity` = sum of `(e_{m+1} − e_m)` in Wh;
    - `TIME` and `PARKING_TIME`: `rawQuantity` = sum of `(sEnd − sStart)` in exact decimal seconds;
    - `MAX_CURRENT` / `MIN_CURRENT`: maximum / minimum `currentA` across slices where that bucket was active
      (omitted when `rawQuantity == 0`).
    Billed `lines` are ordered canonically by `(source == "tariff" ? 0 : 1, elementIndex, dimension)`
    (`dimension` compared ordinally).
- **Arithmetic, price limits and rounding:**
  - All arithmetic uses `System.Decimal` (`96`-bit mantissa, scale `0..28`, half-to-even intermediate division,
    matching `NetDecimal` of WWCP_POI.TS). A number given, or calculated on the way, which it does not hold MUST be
    refused.
  - For each non-`FLAT` bucket with `rawQuantity > 0`, `billedQuantity = ceil(rawQuantity / stepSize) * stepSize`.
    With `unitDivisor = 1000` (`ENERGY`), `3600` (`TIME`, `PARKING_TIME`) or `1` (`FLAT`, `MAX_CURRENT`,
    `MIN_CURRENT`), bucket net cost is `net_b = unitPrice * billedQuantity / unitDivisor`, and when `vat` is
    given, bucket gross cost is `gross_b = (unitPrice * (100 + vat) / 100) * billedQuantity / unitDivisor`
    (multiplying before dividing, matching `EVTalerRates`).
  - **Session `minPrice` and `maxPrice`:** when `offer` applies to every slice of the session and carries
    `chargingTariff`, `offer.chargingTariff`'s `minPrice` and `maxPrice` apply; when `offer` applies to every
    slice and carries `discount` with empty `dimensions`, `tariff`'s `minPrice` and `maxPrice` scaled by
    `(100 − percent) / 100` apply; otherwise `tariff`'s unscaled `minPrice` and `maxPrice` apply. Unrounded
    `subtotalExcludingVAT = sum(net_b)` is clamped to `[minPrice.excludingVAT, maxPrice.excludingVAT]`. When
    every billed bucket specifies `vat` (including when no bucket is billed, giving `0`), unrounded
    `subtotalIncludingVAT = sum(gross_b)` is clamped to `minPrice.includingVAT` and `maxPrice.includingVAT`; if
    a price limit applies (or could bind) while omitting `includingVAT`, `totalIncludingVAT` and `totalVAT` are
    omitted (`null` / `undefined`).
  - `totalExcludingVAT` and (when known) `totalIncludingVAT` are rounded to the ISO 4217 minor unit of
    `currency` (`0` fractional digits for `BIF`, `CLP`, `DJF`, `GNF`, `ISK`, `JPY`, `KMF`, `KRW`, `PYG`, `RWF`,
    `UGX`, `UYI`, `VND`, `VUV`, `XAF`, `XOF`, `XPF`; `3` for `BHD`, `IQD`, `JOD`, `KWD`, `LYD`, `OMR`, `TND`;
    `4` for `CLF`, `UYW`; `2` otherwise) using **half away from zero**, and `totalVAT = totalIncludingVAT −
    totalExcludingVAT`.

### 14.9 Customer consent receipts

A `SessionPriceAgreement` (14.4) is signed unilaterally by the charging station operator after or at session
start; it does not prove which commercial terms the driver accepted before energizing the EVSE. Conversely,
binding a persistent customer certificate or contract identifier into public or shared session evidence would
link charging sessions across stations. A **customer consent receipt** proves bilateral pre-session agreement
without persistent customer identifiers: the driver's app generates a fresh single-session ephemeral COSE
keypair, signs a short-lived **customer consent** (`customerConsent/v1`), and obtains a pre-start
countersignature (`customerConsentReceipt/v1`) from the charging station operator or e-mobility provider
before charging starts.

**Customer consent:**

```json
{ "@context": "https://open.charging.cloud/contexts/wwcp/customerConsent/v1",
  "roamingNetworkId": "rn1", "EVSEId": "DE*GEF*E1*1", "chargingMode": "adhoc",
  "chargingTariffId": "DE*GEF*T_DC", "tariffSHA256": "<64 hex digits>",
  "priceStatementDigest": "<64 hex digits>", "priceStatementSHA256": "<64 hex digits>",
  "chargingTariffOfferId": "gef-evening-20", "offerSHA256": "<64 hex digits>",
  "eMobilityProviderId": "DE-GDF", "nonce": "<32..128 hex digits>",
  "ephemeralKey": { "@id": "<64 hex digits>", "key": "<Base64 COSE_Key>" },
  "consentedAt": "2026-06-01T09:59:40.000Z", "notAfter": "2026-06-01T10:04:40.000Z",
  "algorithm": "Ed25519", "value": "<Base64>" }
```

- A reader MUST refuse unknown properties, another `@context`, `roamingNetworkId`, `EVSEId`, `algorithm` (and,
  when given, `chargingTariffId`, `chargingTariffOfferId` and `eMobilityProviderId`) that are not publication
  identifiers (14.6), a `chargingMode` other than `"adhoc"` or `"contract"`, `eMobilityProviderId` given when
  `chargingMode == "adhoc"`, `nonce` not consisting of `16` to `64` bytes (`32` to `128` even-length lowercase
  hexadecimal digits), `ephemeralKey` naming any property other than `@id` and `key` or failing `POIPublicKey`
  parsing (4.1: no `holder`, `notBefore`, `notAfter` or `usages`), timestamps not written as in 5.4,
  `notAfter` ≤ `consentedAt` or `notAfter − consentedAt` > `900 s` (`15` minutes), or `value` outside `1..131072`
  characters.
- **Commercial hash pairs:** `chargingTariffId` and `tariffSHA256` MUST be given together or omitted together;
  `priceStatementDigest` and `priceStatementSHA256` MUST be given together or omitted together, and require
  `chargingTariffId` and `tariffSHA256`; `chargingTariffOfferId` and `offerSHA256` MUST be given together or
  omitted together; and at least one of `tariffSHA256` and `offerSHA256` MUST be given. Every `…SHA256` and
  `priceStatementDigest` MUST be 64 lowercase hexadecimal digits (`tariffSHA256` and `priceStatementSHA256` as
  in 14.6, `offerSHA256` the SHA-256 of the canonical JSON of the complete `ChargingTariffOffer`).
- **Ephemeral signature:** the signature input is the canonical JSON of `consent` without `value` (`@context`
  included), verified with `ephemeralKey` and `algorithm` as in section 4.

**Customer consent receipt:**

```json
{ "@context": "https://open.charging.cloud/contexts/wwcp/customerConsentReceipt/v1",
  "consent": { … },
  "role": "chargingStationOperator", "signer": "DE*GEF",
  "countersignedAt": "2026-06-01T09:59:41.000Z",
  "algorithm": "Ed25519", "keyId": "<@id>", "value": "<Base64>" }
```

- Exact properties as shown; `role` MUST be `"chargingStationOperator"` or `"eMobilityProvider"` (when
  `role == "eMobilityProvider"`, `consent.chargingMode` MUST be `"contract"` and `consent.eMobilityProviderId`
  MUST equal `signer`), `signer`, `algorithm` and `keyId` MUST be publication identifiers, `countersignedAt`
  MUST satisfy `consent.consentedAt` ≤ `countersignedAt` ≤ `consent.notAfter`, and `value` MUST be `1..131072`
  characters.
- **Countersignature and digest:** the signature input is the canonical JSON of the receipt without top-level
  `value` (`@context` and complete signed `consent`, including `consent.value`, included). The receipt's
  **digest** is the SHA-256 of the canonical JSON of the complete receipt (`value` included), as 64 lowercase
  hexadecimal digits.

**Verification** (`verifyCustomerConsentReceipt` / `CustomerConsentVerification.TryVerify`) against a
`VerifiedChargingStation` for `{ evseId, chargingStarted, now, chargingMode?, tariff?, statement?, offer?,
providerId?, provider?, providerSigningKeys?, excludedKeyMaterial?, revocations?, policy? }` (`chargingStarted` ≤
`now`; optional local `CustomerConsentPolicy` `{ expectedEphemeralKeyThumbprint?, expectedReceiptSHA256? }`, each 64
lowercase hexadecimal digits when given). `provider` is the JSON of the e-mobility provider: where they are not given,
its `@id` is the `providerId` and its `signingKeys` are the `providerSigningKeys`. Its `signingKeys` and `identityKeys`
are read as those of an e-mobility provider in the content of a roaming network (4.1), and a verifier MUST refuse to
verify with a provider whose keys a reader refuses there, e.g. a key given twice, a key both a signing and an identity
key, an identity key naming `usages`, or a signing key naming `calibrationCertificates`:

- When no receipt is supplied, status is `"not-proven"` (`customerIdentity: "ephemeral-unlinked"`,
  `driverOrigin: "unpinned"`).
- Otherwise the receipt is `"invalid"` unless:
  - it parses as a `CustomerConsentReceipt`, `consent.ephemeralKey["@id"]` is disjoint from every RNO, CPO and
    EMSP identity and signing key thumbprint (`station`, `provider`, `providerSigningKeys` and
    `excludedKeyMaterial`), and
    `consent.value` verifies with `consent.ephemeralKey`;
  - `consent.roamingNetworkId == station.roamingNetworkId`, `consent.EVSEId == evseId`, `countersignedAt` ≤
    `chargingStarted` ≤ `consent.notAfter`, and `countersignedAt` ≤ `now`;
  - for `role == "chargingStationOperator"`, `signer == station.operator["@id"]` and `keyId` names a key in
    `station.operatorSigningKeys`; for `role == "eMobilityProvider"`, `signer == providerId` and `keyId` names
    a key in `providerSigningKeys`; in either case the key MUST be valid at both `countersignedAt` and
    `chargingStarted`, MUST allow signing `priceStatements` (4.1), MUST NOT be compromised at `countersignedAt`
    (`revocations`), and `receipt.value` MUST verify with it;
  - `consent.chargingMode` matches `chargingMode` (when given), `consent.eMobilityProviderId` matches
    `providerId` (when given), and `consent`'s tariff, price-statement and offer ID/hash pairs match the exact
    supplied `tariff`, `statement` and `offer` (present iff supplied);
  - when `policy` specifies `expectedEphemeralKeyThumbprint` or `expectedReceiptSHA256`, they match
    `consent.ephemeralKey["@id"]` and the receipt's digest.
- When valid, status is `"driver-pinned-receipt-verified"` (`driverOrigin: "caller-pinned"`) if `policy`
  pinned at least one of `expectedEphemeralKeyThumbprint` or `expectedReceiptSHA256`, and
  `"bilateral-receipt-verified"` (`driverOrigin: "unpinned"`) otherwise (`customerIdentity:
  "ephemeral-unlinked"`). Without caller pinning, a third party proves the counterparty's pre-start commitment
  to those exact terms, while the unlinked ephemeral key does not by itself identify which device generated it.

### 14.10 QI-Digital metrological documents and bundle verification

Metrological certificates and conformity declarations for charging stations and energy meters are exchanged as external
signed documents verified against a `RoamingNetwork` or an RNO-attested `ChargingStationProof` (8.4, with optional
`conformityAssessmentBodyIds` and `calibrationLaboratoryIds`), as specified in the companion profile
[concepts/QIDigital.md](concepts/QIDigital.md):

- **Document kinds:**
  - `DigitalCertificateOfConformity` (`"https://open.charging.cloud/contexts/wwcp/qiDigital/digitalCertificateOfConformity/v1"`,
    kind `"certificateOfConformity"`, key usage `"certificates"`): issued by a `ConformityAssessmentBody` with matching
    4-digit `notifiedBodyNumber` and `notifiedFor` containing `legislation.name`; modules `"B"`, `"F"`, `"F1"`, `"G"`
    name a `model` (`ChargingStationModel` or `EnergyMeterModel`), modules `"D"`, `"D1"`, `"E"`, `"E1"`, `"H"`, `"H1"`
    name a `manufacturer` and quality-system `scope` (e.g. `"MI-003"` for `"EnergyMeter"`), valid for `validFrom` ≤ `at`
    ≤ `validUntil`.
  - `DigitalDeclarationOfConformity` (`"https://open.charging.cloud/contexts/wwcp/qiDigital/digitalDeclarationOfConformity/v1"`,
    kind `"declarationOfConformity"`, key usage `"models"`): issued by the manufacturer of `model`, naming Union
    harmonisation `legislations` and optional `notifiedBodies` (`conformityAssessmentBodyId`, `notifiedBodyNumber`,
    `module?`, `certificateId?`), cross-checked against each named `DigitalCertificateOfConformity`.
  - `DigitalCalibrationCertificate` (`"https://open.charging.cloud/contexts/wwcp/qiDigital/digitalCalibrationCertificate/v1"`,
    kind `"calibrationCertificate"`, key usage `"calibrationCertificates"`): issued by `calibrationLaboratoryId`, a
    `CalibrationLaboratory` of the network (4.1), for a single `item` (`ChargingStation` or `EnergyMeter`), whose
    `manufacturerId`, `modelId`, exact `serialNumber`, `hardwareRevision` and `firmwareVersion` MUST match the effective
    runtime entity in the network or station proof.
  - `PTBCalibrationCertificate` (kind `"ptbCalibrationCertificate"`, key usage `"calibrationCertificates"`): the
    calibration certificate of the PTB as XML (`{https://ptb.de/dcc}digitalCalibrationCertificate`, schema version
    `3.4.0-rc.4`, D-SI 2.3.0), handed over as a text whose bytes are its UTF-8 without a byte order mark, identified by
    its `coreData/uniqueIdentifier`, naming its laboratory and its item by reference types of the namespace `wwcp`,
    signed by one or two enveloped XML signatures whose `dsig11:DEREncodedKeyValue`, or for RSA `ds:RSAKeyValue`, is
    the public key of a signing key of its laboratory, and checked as a `DigitalCalibrationCertificate` is, its `issueDate` in place of `signedAt`
    (QIDigital.md 3.4). A laboratory MAY issue the same calibration in both forms; each is checked on its own.
- **Signature input and digest of the JSON-LD documents:** every QI-Digital JSON-LD document signs the canonical JSON
  of `{ "@context", ...content, "signature": { "signedAt", "algorithm", "keyId" } }` (`signature.value` omitted),
  hashed with SHA-256 for `digest`; the issuer's signing key MUST be valid at `signature.signedAt` and at `at` (and not
  revoked at either instant when a revocation policy is supplied). The `digest` of a `PTBCalibrationCertificate` is the
  SHA-256 of its bytes; its signing keys MUST be valid at every instant of the UTC day of its `issueDate` and at `at`
  (and not revoked then).
- **Accredited calibration:** a calibration certificate of either form counts as accredited when its laboratory names
  an accreditation (4.1) whose `itemTypes` contain the type of its item and which is valid when it was signed: at
  `signature.signedAt` (JSON-LD), throughout the UTC day of its `issueDate` (PTB). A certificate naming a
  `calibrationLaboratoryCode` MUST name the `number` of such an accreditation, compared without case (section 2), whatever the
  policy. An accreditation that ended since does not withdraw a certificate signed while it held.
- **Bundle verification** (`verifyQIDigitalBundle` / `VerifiedQIDigitalBundle.TryVerify`): parses a non-empty set of
  distinct `(kind, id)` QI-Digital documents, the JSON-LD `documents` first, then the XML `xmlDocuments`, verifies each
  against the `RoamingNetwork` (`trustSource: "roaming-network"`) or attested `ChargingStationProof` (`trustSource:
  "station-proof"`), resolves the optional target equipment (`evseId`, `chargingStationId`, `meterSource` as in 14.1,
  `meterId`; or the single `item` shared by present calibration certificates of both forms), cross-checks every `DDoC`
  against its named `D-CoC`s (requiring all named `certificateId`s in the bundle when
  `requireCompleteDeclarationCertificates` is `true`, the default), checks `D-CoC` and `DDoC` coverage of `targetItem`,
  enforces for the calibration certificates of both forms an accredited calibration (`requireAccreditedCalibration`,
  default `true`), `passes` (`requirePassingCalibration`, default `true`) and `!isDueAt(at)`
  (`requireNotDueForRecalibration`, default `true`), and optional required-document flags (`requireTypeExamination`,
  `requireQualitySystemApproval`, `requireDeclarationOfConformity`, `requireCalibrationCertificate`, met by either
  form), and returns `complianceLevel` (`"full-metrological-chain"`, `"conformity-assessed"`, `"calibrated"` or
  `"partial"`) and conservative `validUntil`.

### 14.11 Operational status and availability verification

Verifiers check CPO-signed operational status statements (`statusStatement/v1`, section 12.6) offline against an
RNO-attested `ChargingStationProof` (`VerifiedChargingStation`) in two modes:

- **Point-in-time status & reservation verification** (`verifyStatusStatements` /
  `VerifiedChargingStation.TryVerifyStatusStatements`):
  - Every supplied statement MUST belong to `station.roamingNetworkId` and name the proof's charging pool, charging
    station or one of its EVSEs in the exact spelling of the proof, MUST verify with a signing key of
    `station.operatorSigningKeys` valid at `signedAt` that allows `statusStatements` (4.1), and multiple statements of
    one entity MUST form a contiguous `follows` chain (`sequence + 1` and `previous == digest`) with non-decreasing
    `validFrom`. Before the chain is followed, a statement lying more than `1,000,000` beyond the one before it, more
    than a server would have taken (12.6), is refused as a price statement would be (12.4): `The status statement
    <sequence> of the <entityType> '<entityId>' lies more than 1000000 beyond the one before, <sequence before>!`.
  - At evaluation instant `at` (`station.verification.at` / now by default), the active statement of an entity is the
    latest statement in its chain with `validFrom` ≤ `at`, `at` ≤ `validUntil` (when given), `at` ≤ `signingKey.notAfter`
    (when given), and `at` < `nextStatement.validFrom` (when a successor statement in the chain has `next.validFrom` ≤
    `at`, the successor supersedes the earlier statement). When active and `status == "reserved"`, its verified
    `reservation` (`reservationId`, `expiresAt`, `eMobilityProviderId`, `holderCommitment`) proves the operator's signed
    reservation commitment at `at`.
- **Windowed availability / AFIR compliance audit** (`verifyStatusAvailability` / `VerifiedStatusAvailability.TryVerify`):
  - Given a `VerifiedChargingStation`, target `(entityType, entityId)` in that proof, an audit window `[windowStart,
    windowEnd]` (`windowEnd` > `windowStart`), a non-empty contiguous chain of `StatusStatement`s for that entity
    (`s[i].follows(s[i-1])` and `s[i].validFrom` ≥ `s[i-1].validFrom`), and optional `{ checkpoints, proofs, policy }`:
  - Every statement's CPO signature is verified against `station.operatorSigningKeys` (valid at `s[i].signedAt`, allowing
    `statusStatements`, and not revoked at `s[i].signedAt` under `policy.revocations`). When `policy.requireCheckpoints`
    is `true` (or `proofs` are supplied for statements), each required `StatusStatementProof` MUST verify against a
    supplied `Checkpoint` of `station.roamingNetworkId` carrying at least `policy.requiredWitnesses` distinct trusted
    witness signatures (`policy.witnesses`).
  - Each statement `s[i]` signed with `key[i]` covers the half-open effective interval `[s[i].validFrom, effEnd_i)` where
    `effEnd_i = min(s[i+1]?.validFrom ?? +∞, s[i].validUntil ?? +∞, key[i].notAfter ?? +∞)` (clamped to `≥ s[i].validFrom`),
    intersected with `[windowStart, windowEnd)`.
  - A covered interval is classified as **usable (`upMs`)** iff `(s[i].adminStatus is absent or "operational")` AND
    `s[i].status` is one of `"available"`, `"partialAvailable"`, `"charging"`, `"reserved"`, `"waitingForPlugin"`,
    `"pluggedIn"` or `"occupied"`; otherwise it is classified as **unavailable (`downMs`)**. Any sub-interval of
    `[windowStart, windowEnd)` not covered by any statement is classified as **unstated (`unknownMs`)**, so
    `totalMs == windowEnd − windowStart == upMs + downMs + unknownMs`.
  - Availability is reported deterministically in integer milliseconds and integer basis points
    `availabilityBasisPoints = floor((upMs × 10000) / totalMs)` (`0`..`10000`, e.g. `9900` = `99.00 %`); when
    `policy.minimumAvailabilityBasisPoints` (`0`..`10000`) is set, `meetsTarget` holds iff
    `upMs × 10000 ≥ minimumAvailabilityBasisPoints × totalMs` (and `unknownMs == 0` when `policy.requireCompleteCoverage`
    is `true`).

### 14.12 General proofs of absence

Verifiers check general proofs of absence (`verifyAbsenceProof` / `VerifiedAbsenceProof.TryVerify`) for one or more
target `@id` spellings (`targetIds`, 1 to 16 non-empty strings, e.g. canonical spellings of an EVSE, station, pool,
tariff, certificate or party identification) inside a child array `childArray` under an optional ancestor path
`path = [{ childArray, id }, …]` of a `proof/v1` document (section 8.4):

- **Root authorization:** the `proof/v1` document's `effectiveTree` root MUST verify either against RNO quorum
  attestations under a `RoamingNetworkTrustAnchor` or `IRoamingNetworkTrustAuthority` at `at` (`trustSource:
  "attestation"`, 8.5, 8.6, 13.1), or against the `effectiveTree` ETag of a verified `Checkpoint` / `Commit`
  (`trustSource: "checkpoint-etag"`, 10.4).
- **Path traversal & ancestor absence:** starting at `proof.roamingNetwork` (`TreeNodeKind = "roamingNetwork"`), for
  each step `(stepArray, stepId)` in `path`:
  - `stepArray` MUST be a defined child array of the current `TreeNodeKind` (8.2); else the proof MUST be refused.
  - If `stepId` is present as a leaf in `stepArray` (complete `JArray` or partial `{@size, @leaves}`), traversal
    descends into that child entity.
  - If `stepId` is proven absent in `stepArray` by the bounding-leaf rule below, the target entity below it cannot
    exist either: verification succeeds with `absentAtStep = { depth, childArray: stepArray, targetId: stepId }`,
    once the rest of the request is checked all the same: every further `stepArray` of `path` MUST be a defined child
    array of the kind of the step before it, every further `stepId` a trimmed, non-empty text as above the absent
    ancestor, and `childArray` one of the kind of the last step; else the proof MUST be
    refused, below an absent ancestor as well.
  - Otherwise (e.g. `stepArray` is pruned `{"@merkleRoot": "…", "@size": n}` or partial without bounding leaves around `stepId`), the
    proof is inconclusive and MUST be refused.
- **Bounding-leaf absence rule in `childArray`:** at the target parent entity, `childArray` MUST be a defined child
  array of that parent's `TreeNodeKind`. For **every** `t` in `targetIds` (sorted ordinally without duplicates),
  absence of `t` holds iff:
  1. `childArray` is absent on the parent skeleton (`@size == 0`, `"empty-array"`), OR
  2. `childArray` is a complete `JArray` (whose children's `@id`s are in strict ordinal order), also an empty one, and
     contains no element with `@id == t` (`"complete-array"`), OR
  3. `childArray` is a partial object `{"@size": N, "@leaves": [ … ]}` (`N ≥ 1`, `@leaves` sorted by strictly
     increasing `@index` in `0 .. N − 1` and strictly increasing `@entity.@id`), contains no leaf with `@entity.@id == t`,
     and contains either:
     - a leaf with `@index == 0` and `t < leaf.@entity.@id` (`"before-first"`),
     - a leaf with `@index == N − 1` and `leaf.@entity.@id < t` (`"after-last"`), or
     - two **adjacent** leaves with `@index == i` and `@index == i + 1` satisfying
       `leaf_i.@entity.@id < t < leaf_{i+1}.@entity.@id` (`"between-adjacent"`).
  If `childArray` is pruned (`{"@merkleRoot": "…", "@size": n}`), if any `t` is present in `childArray`, or if the given leaves leave
  an uninspected index gap (`j > i + 1`) across `t`, the proof MUST be refused.

### 14.13 Post-quantum checkpoint evidence records

Before the hash or signature algorithms of an epoch `sourceEpoch` weaken (e.g. classical elliptic-curve signatures
before cryptographically relevant quantum computers), the roaming network operator quorum and/or independent witnesses
re-attest historical checkpoints in a **checkpoint evidence record** (after RFC 4998, section 11.6 point 1):

```json
{ "@context": "https://open.charging.cloud/contexts/wwcp/roamingNetwork/checkpointEvidenceRecord/v1",
  "roamingNetworkId": "rn1",
  "sourceEpoch": 1,
  "targetEpoch": 2,
  "sequence": 0,
  "previousRecordDigest": "<optional hex digest of prior evidence record in a renewal chain>",
  "hashAlgorithm": "sha512",
  "signatureAlgorithms": [ "Ed25519", "ML-DSA-65" ],
  "checkpoints": [
    { "checkpointId": "<epoch-1 checkpoint @id>", "sequence": 0, "commitId": "<commit @id>",
      "eTags": [ … ], "fullCheckpointDigest": "<sha512 hex of canonical checkpoint JSON with signatures>" }
  ],
  "archiveTree": { "@merkleRoot": "<sha512 RFC 9162 MTH>", "@size": 1 },
  "createdAt": "2026-10-25T12:00:00.000Z",
  "signatures": [
    { "algorithm": "ML-DSA-65", "keyId": "<key @id>", "role": "roamingNetworkOperator",
      "signer": "DE*RNO", "signedAt": "2026-10-25T12:00:00.000Z", "value": "<Base64>" }
  ] }
```

- **Hash agility & deterministic Merkle binding:**
  - `hashAlgorithm` MUST be `"sha384"` or `"sha512"` (never `"sha256"`, so every evidence record upgrades hash strength
    to at least 384 bits). `signatureAlgorithms` (1 to 8 distinct canonical COSE algorithm names in ordinal order)
    declares the signature algorithms accepted on this record, and MUST name at least one post-quantum algorithm
    (`ML-DSA-44`, `ML-DSA-44-Ed25519`, `ML-DSA-65`, `ML-DSA-87`): a record naming classical algorithms only is refused.
  - `checkpoints` holds 1 to 1,024 entries of `sourceEpoch` (`1 ≤ sourceEpoch ≤ targetEpoch ≤ 2^32 − 1`), strictly
    ordered by checkpoint `sequence`, and each of another checkpoint: a record naming a `checkpointId` twice, with
    whatever `sequence`, MUST be refused when it is read, also by a verifier that does not ask for this checkpoint.
    For each actual `Checkpoint` verified against the record, its `roamingNetworkId`, `epoch == sourceEpoch`,
    `@id == checkpointId`, `sequence`, `commitId`, `eTags`, and
    `fullCheckpointDigest == H_{hashAlgorithm}(canonicalJSON(checkpoint))` MUST match the entry, binding both the
    checkpoint content and its original signatures.
  - Each entry's RFC 9162 leaf hash is `H_{hashAlgorithm}(0x00 || canonicalJSON(entry))`, and `archiveTree` MUST equal
    `{ "@merkleRoot": MTH_{hashAlgorithm}(leaves), "@size": checkpoints.length }`.
  - `sequence` is `0` for an initial evidence record (`previousRecordDigest` MUST be absent) and `prev.sequence + 1`
    for a renewal record re-timestamping an earlier evidence record (`previousRecordDigest` MUST equal
    `H_{hashAlgorithm}(canonicalJSON(without(previousRecord, "signatures")))`, `createdAt ≥ prev.createdAt`, and
    `targetEpoch ≥ prev.targetEpoch`).
- **Signatures & verification** (`verifyCheckpointEvidenceRecord` / `CheckpointEvidenceRecord.TryVerify`):
  - Each signature signs the canonical JSON of
    `{ "@context": "https://open.charging.cloud/contexts/wwcp/roamingNetwork/checkpointEvidenceRecordSignature/v1", "algorithm", "keyId", "role", "signer"?, "signedAt", "evidenceRecord": <record without signatures, with @context> }`
    using an algorithm listed in `signatureAlgorithms`, with `signedAt ≥ createdAt` (and `≤ evaluatedAt`).
  - Which algorithms count is the verifier's choice, not the record's: a signature counts only when its algorithm is
    also one of the verifier's `acceptedAlgorithms`, by default `ML-DSA-65` and `ML-DSA-87`, for the RNO quorum and for
    witnesses alike. A record outlives the classical algorithms it was made against, and once they are broken anybody
    could make a classical signature. Signatures in other algorithms may stand on the record (hybrid) and are passed
    over. A verifier refuses a record whose `signatureAlgorithms` name none of its `acceptedAlgorithms`. A verifier MAY
    accept classical algorithms explicitly, as long as they are not weak; the record then proves no more than they do.
  - `signedAt` is stated by the signer: it says at which time keys are checked (validity, `revocations`), it does not
    prove when the signature was made. A revocation whose `invalidFrom` is the time of a compromise refuses signatures
    a compromised key backdates; a time anchored independently of the signer is an open point (11.6 point 5).
  - RNO signatures (`role == "roamingNetworkOperator"`) are verified under a current or historical `TrustContext` /
    `OperatorTrust` at `sig.signedAt` (`requiredConsensus` distinct RNO holders when `requireOperatorQuorum` is `true`,
    the default); witness signatures (`role == "witness"`) are verified against locally trusted `TrustedWitness` keys
    valid at `sig.signedAt` (`≥ requiredWitnesses`, default `0`). Invalid or unrecognized extra signatures are passed
    over without spoiling a valid quorum (10.2).
  - A record MUST carry at least one valid signature of an RNO holder or of a trusted witness, also where
    `requireOperatorQuorum` is `false` and `requiredWitnesses` is `0`; one without is refused, as anybody could make it.
- **Long-term evidence chains** (`verifyCheckpointEvidenceChain` / `CheckpointEvidenceChain.TryVerify`): a verifier
  replays the whole chain of evidence records of the checkpoints it keeps, from `sequence` 0 on, under its local
  authority (which fixes `evaluatedAt` and the authority lineage) and a versioned local **long-term verification
  policy**:

  ```json
  { "version": "2026-12",
    "hashes":     { "sha512":    { "from": "…", "until": "…", "renewBefore": "…" } },
    "signatures": { "ML-DSA-65": { "from": "…", "until": "…", "renewBefore": "…", "minPublicKeyBytes": 1952 } },
    "recordAlgorithms": [ "ML-DSA-65" ],
    "witnesses": [ … ], "requiredWitnesses": 0, "revocations": [ { "keyId": "…", "invalidFrom": "…" } ] }
  ```

  An algorithm makes evidence from `from` on and before `until`; evidence made with it holds while it is renewed before
  `renewBefore`. A policy is refused ("Invalid long-term verification policy") without a `version`, where a lifetime
  does not have `from < until ≤ renewBefore`, a hash is not `sha256`, `sha384` or `sha512`, a signature algorithm is not
  one of `Ed25519`, `Ed448`, `EdDSA`, `ES256`, `ES384`, `ES512`, `ES256K`, `ESP256`, `ESP384`, `ESP512`, `ESB256`,
  `ESB320`, `ESB384`, `ESB512`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` or asks for keys of less than one byte,
  `recordAlgorithms` is empty or names an algorithm without a lifetime, `requiredWitnesses` is negative, or a revoked
  `keyId` is not 64 lowercase hex digits.

  Each record comes with an **independent observation**, `{ observedAt, fullRecordSHA512 }`: when the verifier, or
  whoever it trusts for that, saw the record, and the lowercase hex SHA-512 of its full canonical JSON. An observation
  is never taken from the chain itself. The replay:

  1. Without checkpoints, without records or without one observation per record, the chain is refused ("Expected
     checkpoints and one trusted observation per record").
  2. The checkpoints form a line (14.5); under a historical trust context, its authorities cover the time from the
     first checkpoint to `evaluatedAt` without gap or overlap.
  3. Record `i` has `sequence == i` ("Expected uninterrupted evidence starting at sequence zero"); its observation is
     not after `evaluatedAt`, not before the record's `createdAt`, not before the observation before, and names the
     SHA-512 of the record ("Missing or contradictory independent observation").
  4. No checkpoint is younger than the first record ("Evidence predates the checkpoint"). Each checkpoint is
     authorized as in 14.2 with the witnesses and revocations of the policy, its identification hash and its
     signatures made at its `createdAt` and protected through the first observation.
  5. Each record is verified as above, at its observation, with the RNO quorum required, counting signatures of
     `recordAlgorithms` only, and chaining from the record before; its hash made at its `createdAt`, its signatures
     made by its observation, both protected through the next observation (`evaluatedAt` for the last).

  The policy decides on every signature the checkpoint or record verified, before its quorum is counted: signed after
  the evidence was to be made (a checkpoint by the first record, a record by its observation), or of an algorithm
  without a lifetime or outside it, `EVIDENCE_ALGORITHM_INVALID`; protected through `renewBefore` or later,
  `EVIDENCE_RENEWAL_OVERDUE`; of a public key shorter than `minPublicKeyBytes` (EC2: `1 + |x| + |y|`, OKP: `|x|`, AKP:
  `|pub|`), `EVIDENCE_KEY_TOO_SMALL`; else `eligible`. A hash outside its lifetime refuses the checkpoint or record
  ("Hash outside its permitted lifetime"). Where the quorum is missed after the policy denied a signature, the policy
  is named ("Quorum failed after algorithm policy filtering") only if the quorum is reached without it; otherwise what
  refused it stands. A refusal in step 4 or 5 names the checkpoint or record: "checkpoint 0: …", "record 1: …".

  The result names the `policyVersion`, `evaluatedAt` and, per checkpoint (`checkpointId`) and per record
  (`sequence`, `recordDigest`, `observedAt`, `fullRecordSHA512`), its `hashAlgorithm`, until when it is
  `protectedThrough`, its `holders` and `witnesses`, and the decision on each of its `signatures` (`algorithm`,
  `keyId`, `signedAt`, `publicKeyBytes`, `result`).

### 14.14 Emergency epoch recovery

When a roaming network operator loses control of a majority of its identity keys and therefore cannot sign a `KeyStatement`
or the `final` checkpoint of `abandonedEpoch` (section 11.6 point 2), surviving RNO identity-key holders (if any) and
independent witnesses that co-signed the latest witnessed checkpoint of `abandonedEpoch` execute an **emergency epoch
recovery ceremony**:

```json
{ "@context": "https://open.charging.cloud/contexts/wwcp/roamingNetwork/epochRecovery/v1",
  "roamingNetworkId": "rn1",
  "abandonedEpoch": 1,
  "newEpoch": { "epoch": 2, "profiles": { … } },
  "anchorCheckpoint": {
    "checkpointId": "<last witnessed checkpoint @id>", "sequence": 6,
    "commitId": "<commit @id>", "revision": 18, "eTags": [ … ]
  },
  "newAnchor": {
    "@id": "rn1", "urls": [ "https://hub.example/poi/RNs/rn1" ],
    "keys": [ "<new holder key @id>", … ], "minConsensus": 2
  },
  "recoveryGenesis": { "@id": "<epoch-2 genesis @id>", "roamingNetworkId": "rn1", "revision": 0, "epoch": 2,
                       "eTags": [ … ], "profiles": { … } },
  "newOperator": { "@id": "DE*RNO", "minConsensus": 2, "identityKeys": [ … ], "keyStatement": { … },
                   "signingKeyCertificates": [ … ] },
  "reason": "Loss of 2-of-3 HSM shards at Alpha and Beta facilities",
  "signedAt": "2026-10-26T12:00:00.000Z",
  "validUntil": "2026-11-26T12:00:00.000Z",
  "survivingHolderSignatures": [ { "algorithm": "Ed25519", "keyId": "<old identity key @id>", "value": "<Base64>" } ],
  "witnessSignatures": [
    { "witness": "WITNESS-DE-1", "algorithm": "Ed25519", "keyId": "<witness key @id>",
      "signedAt": "2026-10-26T12:00:00.000Z", "value": "<Base64>" }
  ] }
```

- **Cryptographic anti-takeover & anti-rollback invariants** (`verifyEpochRecovery` / `EpochRecovery.TryVerify`):
  1. `newEpoch.epoch` MUST equal `abandonedEpoch + 1` (`1 ≤ abandonedEpoch ≤ 2^32 − 2`), `validUntil > signedAt`, `signedAt` ≤
     `policy.at` ≤ `validUntil` for the time `policy.at` a verifier MUST give, `newAnchor` MUST
     be a canonical embedded `TrustAnchor` without `@context` for `roamingNetworkId` with public `https://` URLs, and
     `newOperator` MUST carry a valid `keyStatement` signed by at least `newAnchor.minConsensus` holders of `newAnchor`.
     Every signature of its `keyStatement` and of its `signingKeyCertificates` MUST be made in an algorithm `newEpoch`
     accepts (11.1): `newOperator` is the operator of `recoveryGenesis`, the first version of `newEpoch`.
  2. When the full `Checkpoint` object of `anchorCheckpoint` is supplied (mandatory unless pre-verified), its `@id`,
     `epoch == abandonedEpoch`, `sequence`, `commitId`, `revision` and `eTags` MUST match `anchorCheckpoint`, AND it
     MUST carry valid `roamingNetworkOperator` signatures of at least `minConsensus` distinct holders of the pre-loss
     `TrustAnchor`, by signing keys that `anchorVersion` (point 3) certifies for their identity keys (8.6), valid at
     their `signedAt` and for signing as a party, AND valid witness signatures of at least `requiredAnchorWitnesses`
     (default `2`) distinct locally trusted witnesses (`policy.witnesses`): the operator carried the anchor before the
     loss, and independent witnesses confirmed that the pre-loss history up to `anchorCheckpoint` cannot be rolled
     back. Witnesses alone cannot make an anchor.
  3. `recoveryGenesis` MUST be a valid genesis `Commit` of `newEpoch` (`revision == 0`, `epoch == newEpoch.epoch`,
     `profiles == newEpoch.profiles`). The pre-loss `anchorVersion` (`RoamingNetwork` of `anchorCheckpoint`) and the
     post-recovery `recoveryVersion` (`RoamingNetwork` of `recoveryGenesis`) MUST be supplied, `anchorVersion` MUST match
     `anchorCheckpoint.eTags`, `recoveryVersion` MUST match `recoveryGenesis.eTags`, and `recoveryVersion` MUST differ
     from `anchorVersion` **only** in `operator` (`identityKeys`, `keyStatement`, `signingKeyCertificates`,
     `minConsensus`, `lastChange`) and root `lastChange` — every CPO, pool, station, EVSE, tariff, manufacturer and
     certificate of the network MUST remain byte-for-byte identical, preventing a recovery ceremony from tampering with
     network infrastructure or historical metering keys! `recoveryGenesis` MUST carry `roamingNetworkOperator`
     signatures of at least `newAnchor.minConsensus` distinct holders of `newAnchor`, by signing keys that
     `newOperator.signingKeyCertificates` certifies for their identity keys, valid at their `signedAt` and for signing
     as a party, in algorithms `newEpoch` accepts: its holders confirm the content the new epoch starts with, not only
     their keys. A verifier MUST refuse the recovery when any `roamingNetworkOperator` signature of `recoveryGenesis` is
     not such a one; signatures of it in other roles are judged where the commit is taken (5.4).
  4. Let `content` be the `epochRecovery/v1` object without `survivingHolderSignatures` and `witnessSignatures` (with
     `@context`). Each entry in `survivingHolderSignatures` signs `canonicalJSON({ ...content, "algorithm", "keyId",
     "role": "survivingHolder" })` with a distinct identity key from the verifier's pre-loss `TrustAnchor` /
     `TrustContext` (`oldIdentityKeys`), counting at most one vote per pre-loss holder (`signedBySurvivingHolders ≥
     policy.requiredSurvivingHolders`, default `1`; `0` is allowed ONLY when `policy.allowZeroSurvivingHolders` is
     explicitly `true`). Each entry in `witnessSignatures` signs `canonicalJSON({ ...content, "algorithm", "keyId",
     "role": "witness", "signedAt", "witness" })` with a locally trusted witness key (`policy.witnesses`) valid at
     `signedAt`, requiring at least `policy.requiredRecoveryWitnesses` (default `2`) distinct witness organizations (or
     distinct witness IDs when no organization map is given). Every signature that counts, of a surviving holder
     whose key `oldIdentityKeys` names or of a trusted witness signing within `signedAt` … `validUntil`, MUST use an
     algorithm that `newEpoch.profiles.signatureAlgorithms` accepts (every one the verifier implements, when it is
     empty; 11.1). A verifier MUST refuse the recovery otherwise, as it refuses an invalid signature of such a
     signer, rather than not count that signature. A recovery leads into the new epoch, often because an algorithm
     of the abandoned one no longer holds (section 11), and is bound by the algorithms of that epoch, as the commits
     of the epoch are. Surviving holders whose identity keys use an algorithm the new epoch does not accept leave
     their signatures out: the recovery then relies on its witnesses (`allowZeroSurvivingHolders`), or the new epoch
     accepts that algorithm as well.
     Without surviving holders, the witnesses alone decide who the holders of the new epoch are: the old operator
     consents to nothing. A verifier trusts a recovery only as far as it trusts these witnesses, and pins `newAnchor`
     only after review (point 5).
  5. **Review-before-trust output:** `verifyEpochRecovery` / `EpochRecovery.TryVerify` NEVER mutates local trust
     automatically; it returns a `VerifiedEpochRecovery` proposal (`recoveryDigest`, `newPolicyId`, `newAnchor`,
     `signedBySurvivingHolders`, `signedByWitnesses`; the content besides the operator is preserved whenever it
     verifies, point 3) that preserves all historical verification up
     to `anchorCheckpoint` and requires explicit caller/user approval before pinning `newAnchor` for `newEpoch`.

### 14.15 Open points

1. **Measurement keys beyond P-256 and EVSE meters (resolved in section 14.1):** deterministic `meterSource` selection
   (`"evse-meter"`, `"station-meter"`, `"charging-station"`), `signatureMethod` matching, COSE `EC2`/`OKP`/`AKP` and
   metrology prime curves, and X.509 `certificateChain` / `trustedCertificates` anchoring are specified in 14.1 and 14.2.
2. **Early offer exhaustion statements:** runtime statements proving when an offer became `exhausted` before
   `notAfter` (9.5, point 2; deterministic tariff and offer cost calculation is specified in 14.8).
3. **Witness discovery and actual time (witness discovery resolved in section 13.4):** curator-signed witness and trust
   discovery lists (`trustList/v1`) are specified in 13.4; independently attested physical measurement time remains open.
4. **Further XML signatures of PTB calibration certificates:** `Ed25519` and `Ed448` (RFC 9231) and `PS256` to `PS512`
   (RSA-PSS) are refused until both reference libraries, DCC.NET and DCC.TS, write and read them alike (QIDigital.md
   3.4).
5. **Verification reports:** the signed report of a local verification (`createVerificationReport` of WWCP_POI.TS) is a
   profile of that implementation, not an object of this specification: its steps and counters are those of one
   implementation. A report states what its signer concluded, and authorizes nothing. A format to be compared between
   implementations would compare inputs, configuration and findings only.
