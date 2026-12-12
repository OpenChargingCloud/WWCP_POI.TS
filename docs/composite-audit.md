# Composite meter evidence audit

## Reproduce the fixtures

Use the repository lockfile. The [manifest](../tests/vectors/composite/manifest.json) records the
exact file digests, DER fingerprints, profile OIDs and fixed times. Each of the five PTB containers
is an independent test history with a genesis commit. They share test identities. Do not combine
their checkpoint heads into one production history.

```sh
npm ci
npm run vectors:check
npm run verify
npm run examples
npm pack --dry-run
npm audit --omit=dev
npm audit
npm audit signatures
```

`vectors:check` regenerates all five sessions, the manifest and the external fixture policy in memory,
then compares their bytes with the checked-in files. Use `npm run vectors:write` only for intentional
fixture changes and inspect the resulting diff. The generator starts with the existing
`tests/vectors/history-session.json` and `history-witnesses.json` demonstration data. All seeds
are public. It uses deterministic ML-DSA signing, RFC 6979 ECDSA or deterministic EdDSA,
a fixed OCMF payload and an empty application context. The ML-DSA context is the profile label.
The SHAKE256 prehash produces 64 bytes. P-384 signs the representative with SHA-384 and DER output.

The generator validates a complete two-station network, derives its JSON, CBOR and effective-tree
ETags, builds the commit, prunes one station and signs the retained root with two certified Ed25519
keys. A later checkpoint signs the one-commit tree with two other certified keys and a witness.
The station path has one sibling. The commit proof has size one and the required empty path.
The historical statement and signer certificates expire before the later checkpoint.
The test-only [policy](../tests/vectors/composite/policy.json) pins both identity keys and the
witness separately from the evidence that they authenticate.

## Verify the OCMF signatures independently

On Node 26, run `node tests/build/verify-composite-openssl.mjs`. The Node 26 CI job runs
this check for every profile. It reconstructs the two component SPKIs for OpenSSL in the test
process, reproduces the message representative from each original OCMF payload and verifies
both signatures. This check is independent of the generator, WWCP/POI and ChargyCore. It
does not authorize keys or check the historical evidence.

## Check with ChargyCore

After building both projects, pass the path of a ChargyCore checkout with composite OCMF support.

```sh
npm run test:chargy -- ../ChargyCore.TS
```

The [consumer check](../tests/build/charged-composite.mjs) uses a process-local Node resolution hook
to supply this checkout's built WWCP package to the unmodified ChargyCore Node build.
It exercises the lazy WWCP adapter and the verification report. It checks both readings, the
reported SPKI fingerprint, valid measurement signatures and verified key trust. It also corrupts
each signature component separately while leaving the proof intact. The optional sibling checkout
is unnecessary for the default build and tests.

## Review checklist

| Invariant | Implementation and regression coverage |
| --- | --- |
| Canonical DER, OID, component ordering, widths and points | `src/crypto/ber.ts`, `src/crypto/publicKeys.ts`, `tests/compositeKeys.test.ts` |
| Exact leaf SPKI with independent CA signature policy | `src/verifier/measurementKeys.ts`, `tests/meterCertificateChainRules.test.ts` |
| Inclusion, assignment, rotation, conflict, revocation, publication and quorum | `src/verifier/historicalMeasurements.ts`, `tests/build/composite.test.js` |
| No combined authorization of single keys, no component fallback | `tests/build/composite.test.js`, `tests/compositeKeys.test.ts` |
| Legacy identifiers and COSE normalization | `tests/measurementKeys.test.ts`, `tests/measurementPublicKey.test.ts` |
| Browser decoding without Node APIs | `tests/browser/browser.test.ts` |

The [measurement profile](composite-meter-keys.md) specifies the verification boundary and limits.
No claim of a production trust relationship follows from these fixtures.
