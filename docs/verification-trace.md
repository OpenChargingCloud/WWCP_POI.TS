# Reviewing a verification decision

## Reproduce the two outcomes

From a checkout with the locked dependencies installed, run the following commands. Both use the same
[composite fixture](../tests/vectors/composite/MLDSA65-ECDSA-P384-SHA512.chargy) and the separate
[local test policy](../tests/vectors/composite/policy.json). No external service participates in either check.

```sh
node --import tsx examples/verification-trace.ts > accepted.json
node --import tsx examples/verification-trace.ts --revoked > revoked.json
```

The [example](../examples/verification-trace.ts) checks the container SHA-256 against the [manifest](../tests/vectors/composite/manifest.json).
It emits a fixture digest, the local revocation choice, the decision and the versioned trace.
It exits successfully when the expected decision is observed, including the deliberate refusal in the second run.

| Observation | Accepted | Revoked |
| --- | --- | --- |
| Local authorization | Valid | Valid |
| Assignment at 2026-06-01 10:00 UTC | Selected | Selected |
| Assignment at 2026-06-01 10:30 UTC | Selected | Revocation effective at this instant |
| Publication | RNO quorum, one trusted witness and commit inclusion | No publication check reached |
| Final result | `ok: true` | `ok: false`, `METER_KEY_REVOKED` |

The verifier checks the assignment at the submitted measurement times. The expected fingerprint is
`113665785b73a6bc12368738470a62e05aa063a862e515a95baeadc9cc4f786c`.
The historical result makes no independent time or latest-version claim. The
[composite audit](composite-audit.md) covers verification of the original OCMF signatures in OpenSSL and ChargyCore.

## Portable reports

The [versioned report](audit/verification-report.md) captures the trace inside a fresh verification
budget. It binds input provenance, effective policy and decision to the same run and supports
COSE authentication and independent replay.

## Integration

Use a fresh collector per operation. Pass the same instance to local trust evaluation and the dependent
verification to keep both in one report. Omit the final argument to run without collecting a trace.
When an optional policy or options argument precedes the trace, pass `{}` or `undefined` in that position.

| Entry points | Observations |
| --- | --- |
| `TrustContext.evaluate`, `TrustContext.create`, `HistoricalTrustContext.create` | Local pins, statement signatures and distinct holders. Historical creation checks the reference at its signing time. |
| `ChargingStationProof.verify`, `verifyChargingStation` | Root, attestation decisions, holder quorum and station selection |
| `verifyMeterKey`, `verifyHistoricalMeterEvidence` | Candidate per time and version, key fingerprints, revocations, selection and publication |
| `verifyCheckpointSignatures`, `verifyAuthorizedCheckpoint`, `verifyCheckpointEvidenceRecord` | Quorums, signatures for checkpoints, record digest and coverage for evidence records |
| `verifyEvidence`, `verifyChargingDocumentKeys` | Session evidence, station verification and document key selection |
| `verifySessionPriceEvidence`, `assessSessionPriceEvidence` | Signature, agreement, applicability, publication, pre-start receipt and consent decisions |
| `verifyArchiveSegment`, `verifyTrustedArchiveSegment` | Commit and batch coverage. Only the trusted variant checks checkpoint authority. |
| `verifyQIDigitalBundle` | Document digests, signing keys, signing times, PTB policy decisions, target selection and bundle result |
| `PTBCalibrationCertificate.verify(network, at, requireAccreditation, trace)` | Laboratory, individual signers, accreditation and network item identity |

A trace is a local diagnostic record. Keep the original documents, the verifier version, policy and reference
times for replay. Never authorize a key or accept a claim on the basis of a serialized trace. A trace contains
identifiers, hashes and times that can correlate sessions. Limit access and retention accordingly. The built-in
steps omit raw documents, raw key material, signature values, meter serial numbers and exception messages.

## PTB calibration decisions

The [A17 audit procedure](audit/README.md#review-a-ptb-xml-calibration-certificate) uses a frozen
XML document. In a bundle, follow `qi.ptb.parse`, `qi.ptb.laboratory`, one `qi.ptb.signature` per signer,
`qi.ptb.accreditation` and `qi.ptb.item`. The bundle checks `qi.ptb.revocation` per key, then
`qi.ptb.conformity` and `qi.ptb.recalibration`. A successful `qi.document` can still precede
a failed `qi.target` when the selected EVSE differs. Inspect the enclosing `qi.bundle` result.

For XML, `signedAt` denotes the start of the UTC issue date. It does not establish an exact signing
instant. A missing due date produces `not-applicable`. A waived failure produces `ignored` with
`CALIBRATION_FAILED` or `CALIBRATION_EXPIRED`. If accreditation is optional, a named laboratory
code is still checked. Only an unnamed code permits the accreditation step to be skipped.

## Reading version 1

`trace.steps` returns a frozen snapshot. `JSON.stringify(trace)` serializes `{ version: 1, steps: [...] }`.
Children are ordered by execution. An exception leaves the steps already collected available to the caller.
Each step has an `id`, a `requirement` referring to the WWCP/POI section or example and a `result`.
The [typed definitions](../src/verificationTrace.ts) list IDs and optional metadata. Times are Unix milliseconds.
`inputDigest` identifies the relevant signed content or tree root for that step. It can be a textual ETag.
The example separately hashes the original file.

- `valid` means the named check succeeded. A valid signature may still have an unauthorized or duplicate
  disposition. Consult the corresponding quorum step for the number of distinct holders or witnesses.
- `incomplete` means a [resource budget](resource-limits.md) stopped the operation. Treat the outcome as undecided.
- `invalid` means that check failed. A historical candidate can fail while another version covers that time.
- `ignored` indicates an input that did not contribute. The disposition explains why.
- `missing`, `not-applicable` and `not-proven` distinguish absent evidence, a disabled check and an unestablished claim.

A valid parent describes its own scope. For instance, an archive integrity check can succeed with missing
checkpoints and a report can be produced for an invalid price. Use the typed verification result and policy
for decisions. The trace never changes a mandatory check into an optional one.

## Error compatibility

Use `reasonCode` on a caught `POIError`, on a failed `check()` result or on a denied `TrustEvaluation`.
Price reports expose `reasonCodes` for their separate dimensions. The
[code list](../src/errors.ts) includes the following examples.

| Reason | Meaning |
| --- | --- |
| `TRUST_QUORUM_NOT_REACHED` | The trusted identity holders did not meet the statement quorum |
| `AUTHORIZATION_DEADLINE` | The historical operation clock is invalid or outside the active interval |
| `METER_IDENTITY_MISMATCH` | The selected measurement signer or requested key profile does not match |
| `METER_KEY_REVOKED` | Local revocation applies to the meter key or its chain at the reading time |
| `METER_COVERAGE_MISSING` | No assignment covers a reading and no single more specific reason applies |
| `CHECKPOINT_MISSING` | Required checkpoint or inclusion evidence is absent |
| `WITNESS_QUORUM_NOT_REACHED` | Insufficient trusted witnesses |
| `ARCHIVE_COVERAGE_MISSING` | A required commit lacks authenticated coverage |
| `CALIBRATION_EXPIRED` | Recalibration is due under the selected policy |

Errors without a more specific classification use `INVALID_DATA`. Wrapping a `POIError` with
`{ cause: error }` preserves its reason unless the wrapper sets a code explicitly. No runtime classification
depends on parsing a message. The legacy `MeasurementKeyError.code` values such as `identity-mismatch`
are unchanged. `check()` rethrows unexpected exceptions. A traced operation records those as
`UNEXPECTED_ERROR` and rethrows the original exception.

## Audit work packages

The identifiers below belong to WWCP_POI.TS. Other implementations have their own review plans.

| ID | Review area | Starting point |
| --- | --- | --- |
| P0.1 | Mandatory price publication and diagnostic assessment | [Session prices](../src/verifier/sessionPrices.ts) |
| P0.2 | Expiry of local permission for historical replay | [Historical measurements](../src/verifier/historicalMeasurements.ts) |
| P0.3 | Archive completeness and authenticated coverage | [Archive verification](../src/verifier/archiveRedaction.ts) |
| P1.1 | Structured refusal codes | [Errors](../src/errors.ts) |
| P1.2 | Optional verification trace | [Offline example](../examples/verification-trace.ts) |
| P1.3 | Readable verification stages | [Implementation map](#reviewing-branches-and-refusals) |
| P1.4 | Branch coverage and negative tests | [Coverage thresholds](../vitest.verifier.config.ts) |
| P1.5 | Resource limits and performance | [Operation budget and benchmark](resource-limits.md) |

## Reviewing branches and refusals

Run `npm run test:coverage:verifier` with the locked development dependencies. Open
`artifacts/verifier-coverage/index.html` to inspect the uncovered branches or read
`artifacts/verifier-coverage/coverage-summary.json` for the counts. The Node 26 CI job publishes
both in the `verifier-coverage` artifact. The [configuration](../vitest.verifier.config.ts)
lists the focused suites and enforces branch minima separately for 68 modules.
The extracted change handlers also share a 72% minimum. Entity readers and reference checks
each retain a 78% group minimum. Each of the three entry files keeps its previous individual floor.

| Decision under review | Implementation | Examples of negative cases |
| --- | --- | --- |
| Is a merged change applied like an ordinary change? | [dispatch.ts](../src/history/changes/dispatch.ts) | [Written value checks, captured old values and pinned replay digests](../tests/networkValidation.test.ts) |
| Are indexes discarded after a failed review? | [scope.ts](../src/network/references/scope.ts) | [Nested interruption and missing manufacturer on the next review](../tests/networkValidation.test.ts) |
| Which equipment supplied the key? | [measurementKeys.ts](../src/verifier/measurementKeys.ts) | [Blank or inconsistent meter identity, missing station keys, unsupported method](../tests/measurementKeys.test.ts) |
| Was the key usable at each reading? | [historicalMeasurements.ts](../src/verifier/historicalMeasurements.ts) | [Compromise at signature time or at the second reading, revoked checkpoint signer](../tests/historicalMeasurements.test.ts) |
| Can each proof be tied to a checkpoint? | [evidence.ts](../src/verifier/evidence.ts) | [Missing commit, price or preceding checkpoint](../tests/evidence.test.ts) |
| Does the CPO assignment bind the tariff to this session? | [sessionPrices.ts](../src/verifier/sessionPrices.ts) | [Foreign signer, malformed assignment digest, proof without checkpoint](../tests/sessionPrices.test.ts) |
| What does the archive prove? | [archiveRedaction.ts](../src/verifier/archiveRedaction.ts) | [Empty statement batches, missing roots, incomplete authorized coverage](../tests/lifecycle.test.ts) |
| Which certificates and declarations apply? | [qiDigital.ts](../src/verifier/qiDigital.ts) | [Duplicate documents, revoked issuer, incomplete declaration, conflicting equipment selectors](../tests/qidigital.test.ts) |
| Does the PTB XML bind this meter and both signers? | [ptbCalibrationCertificate.ts](../src/qidigital/ptbCalibrationCertificate.ts) | [Schema, whole-document reference, serial, accreditation, second signer cutoff and waivers](../tests/ptbCalibrationCertificate.test.ts) |
| Can replay start from this snapshot? | [history.ts](../src/history/history.ts) | [Malformed components, mismatched revisions, foreign checkpoint and missing verified role](../tests/snapshots.test.ts) |

For a time boundary, reproduce both sides with the same signed input. For example, the historical
test moves the local compromise time from one millisecond after the second reading to the instant
of that reading. Compare the selected readings and the refusal code. A recorded branch hit alone
cannot establish that the verifier reached the right conclusion.

The full `npm run test:coverage` run reports the Node suite under `coverage/`, including a separate
`coverage-summary.json`. It includes additional modules and test cases.
Compare runs with the same scope, source revision and toolchain when measuring changes to the tests.
