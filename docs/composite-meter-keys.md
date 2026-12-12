# Composite measurement keys

## TypeScript profile for WWCP/POI sections 8, 10.4 and 14.1

Version 0.8.0 accepts the following [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html)
SubjectPublicKeyInfo (SPKI) profiles. The OID is authoritative. The name is the exact
`key.algorithm` returned to ChargyCore and the OCMF `SA` expected for that key.

| OID | Algorithm | ML-DSA bytes | Traditional bytes | Total DER bytes |
| --- | --- | ---: | ---: | ---: |
| 1.3.6.1.5.5.7.6.39 | MLDSA44-Ed25519-SHA512 | 1312 | 32 | 1365 |
| 1.3.6.1.5.5.7.6.46 | MLDSA65-ECDSA-P384-SHA512 | 1952 | 97 | 2070 |
| 1.3.6.1.5.5.7.6.48 | MLDSA65-Ed25519-SHA512 | 1952 | 32 | 2005 |
| 1.3.6.1.5.5.7.6.49 | MLDSA87-ECDSA-P384-SHA512 | 2592 | 97 | 2710 |
| 1.3.6.1.5.5.7.6.51 | MLDSA87-Ed448-SHAKE256 | 2592 | 57 | 2670 |

Publish a single measurement key object with `@id`, `key` and an optional `certificateChain`.
The value is canonical standard Base64 of one DER SPKI. AlgorithmIdentifier contains only the OID.
The primitive BIT STRING has zero unused bits and holds raw ML-DSA bytes immediately followed by
the traditional key. The traditional component is a nonidentity prime-order Ed25519 or Ed448 point
in canonical encoding, or an uncompressed secp384r1 point starting with 04. No nested SPKIs,
NULL parameters, trailing bytes, alternative order or COSE representation are defined here.

The ML-DSA encoding packs a 32-byte seed and fixed-width ten-bit coefficients. It has no spare
bits or checksum. The verifier enforces the exact width and rejects an all-zero placeholder.
Changing a byte or reordering bytes can produce another structurally valid key. A parser alone
cannot detect that substitution. The fingerprint and authenticated tree bind the complete byte
sequence. The consumer must also verify both signature components over the original measurement.

`id` and `canonicalId` both equal lowercase hex SHA-256 of **all DER SPKI bytes**. The binding
retains `idScheme: 'sha256-spki'`, `sourceFormat: 'spki-der'`, the original Base64 `value` and
`encodings: ['SubjectPublicKeyInfo', 'DER', 'base64']`. Neither half becomes an authorized
standalone key. Publishing two independent keys never grants authority to a composite.
Component reuse does not transfer authorization or revocation between identities. If a component
is compromised, callers must revoke each affected composite ID. Avoid component reuse in production.

## Selection and evidence

Use `signatureMethod: 'OCMF'` to select the measurement format. Use the optional case-sensitive
`keyAlgorithm` request field to require one profile. An explicit `keyId` is still required when
the signer publishes multiple keys. The profile never selects among them. For example, given
a locally authorized `context`, the station proof and the IDs of a particular measurement:

```ts
const request = {
    evseId, meterId, meterSerialNumber, keyId,
    keyFormat: 'spki-der' as const,
    signatureMethod: 'OCMF',
    keyAlgorithm: 'MLDSA65-ECDSA-P384-SHA512'
};
const snapshot = verifyMeterKey(context, chargingStationProof, request);
const history = verifyHistoricalMeterEvidence(currentContext, historicalEvidence,
    { ...request, measurementTimes },
    { requirePublication: true, requiredWitnesses: 1, witnesses, revocations });
```

The snapshot needs a context evaluated within its attestation interval. Historical verification
uses fresh local authority and evaluates each signed measurement timestamp separately. For rotation
between unambiguous single-key versions omit the ID pin and, if the profile changes, the algorithm
pin. Overlapping assignments with different canonical keys cause a conflict before the algorithm
constraint is applied. Revocation starts at `invalidFrom` inclusive. Witnesses and trust anchors
come from local policy. Checkpoint inclusion establishes publication, without proving independent
measurement time or global freshness.

A leaf certificate must contain the identical DER SPKI. The existing CA algorithm policy applies
to issuers. The five new names are measurement profiles only. The POI COSE signature registry,
epoch policies and certificate signature algorithms are unchanged. Existing single-key SPKI
and COSE thumbprint rules remain in force. No wire schema or historical evidence context changed.

See the [audit procedure](composite-audit.md) for executable examples and consumer checks.
