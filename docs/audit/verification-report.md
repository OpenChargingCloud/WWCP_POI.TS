# WWCP/POI verification report v1

A report records one local verification. It answers what the verifier concluded from specific bytes,
under a particular policy and clock. The report signer, roaming network authority, witnesses and
measurement keys are independent roles. Always inspect `decision.result` after authenticating a report.

## Reproduce the A17 example

From a checkout with the locked dependencies installed, run the following in a shell that preserves
stdout bytes. The example uses the frozen network and XML files and an independent network pin.
It makes no network requests.

```sh
node --import tsx examples/verification-report.ts > artifacts/verification-report.json
node --import tsx examples/verification-report.ts --json artifacts/verification-report.json
```

The first invocation emits canonical JSON without a trailing newline. The second runs the verifier
again and emits the fresh result. Use `--mcbor file.cbor` for the binary encoding or
`--cose report.cose signer-public.cbor` to authenticate a signed report before replay.
The example deliberately checks this one fixture and its exact configuration.
New audit packages include the JSON under `reports/verification-report.json`.

## Capture, authenticate and replay

```ts
import {
    createVerificationReport,
    serializeVerificationReport,
    encodeVerificationReportToMcbor,
    signVerificationReportCose,
    verifyVerificationReportCose,
    replayVerificationReport,
    type VerificationReportPlan,
    type ReportInput,
} from '@open-charging-cloud/wwcp-poi';

// network and xml are original Uint8Array inputs. The pin below belongs only to the A17 fixture.
const plan: VerificationReportPlan = {
    profile: 'qi-bundle',
    authoritySha256: '9fe56fdfd76a293e157731ce609e7f43059c345f69b7a60094558e2f44a483e7',
    evaluatedAt: Date.parse('2026-12-20T20:12:45Z'),
    target: { evseId: 'DE*GEF*E2*1' },
    policy: {},
};
const inputs: ReportInput[] = [
    { role: 'network', bytes: network },
    { role: 'ptb-xml', bytes: xml, source: 'lab-export' },
];
const local = createVerificationReport(plan, inputs);
const json = serializeVerificationReport(local);
const mcbor = encodeVerificationReportToMcbor(local);
const envelope = signVerificationReportCose(local, privateCoseKey);

// The recipient selects the public key and plan independently.
const authenticated = verifyVerificationReportCose(envelope, pinnedPublicCoseKey);
const reproduced = replayVerificationReport(authenticated.report, plan, inputs);
// The report of an earlier version or of other software: compare inputs, configuration and decision only.
const confirmed = replayVerificationReport(authenticated.report, plan, inputs, { match: 'findings' });
if (reproduced.decision.result !== 'valid') {
    console.log(reproduced.decision.reasonCode);
} else {
    console.log(reproduced.decision.finding);
}
```

Use `parseVerificationReport(json)` or `decodeVerificationReportMcbor(mcbor)` to read unsigned data.
These functions check the format and internal digests. Anyone able to change an unsigned report can
also recompute those digests. Only a fresh immutable result from creation or replay can be signed.

## Inputs and local trust

All times are integer Unix milliseconds. Pass the original bytes in the following order. A source
label and a receipt time may be attached to each input. Neither causes retrieval or proves origin.
When using the HTTP client, enable `retainOriginalBytes` and preserve the original response bodies.
Text parsing followed by reserialization may change a digest even when the document still verifies.

| Profile            | Ordered roles                                                                                                            | Local authority and time                                                                                                                                                               |
| ------------------ | ------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `qi-bundle`        | `network` or `trust-anchor` followed by `station-proof`, then JSON `document` inputs followed by `ptb-xml` inputs        | Pin SHA-256 of the original network or anchor bytes. Verify at `evaluatedAt`. An accepted bundle may be partial. Check its `complianceLevel`.                                          |
| `historical-meter` | `trust-anchor`, then a Chargy `session` or separate `key-statement` and `historical-evidence`, then optional `witnesses` | Pin anchor bytes and set `policy.trustedIdentityKeyIds`. Evaluate trust at `evaluatedAt`. Supply `target.measurementTimes` and the meter selection independently.                      |
| `session-evidence` | A10 `session-evidence`, then optional `witnesses`                                                                        | Pin SHA-256 of the UTF-8 bytes of the decoded `trustAnchor` string independently. Require the selected EVSE. The proof and prices are evaluated at the charging start in the evidence. |

The historical and session profiles accept `policy.witnessesSha256` for the exact witness list bytes.
A witness input and pin must appear together. Set `requiredWitnesses` explicitly when required.
For a historical meter, the result records the selected key and algorithm for each requested reading.
This profile checks the POI assignment. Use ChargyCore separately for the original meter signatures.
The report leaves independent time and latest-version evidence at `not-proven`.

## Disclosure and replay invariants

- `digests` is the default. Preserve the detached inputs, their metadata and the local plan separately.
  The report omits the original bytes and the target object. It still includes policy, key identifiers,
  timestamps, hashes, source labels and nested observations. Restrict access and retention.
- With `{ evidence: 'full' }`, the report includes the target and original bytes in canonical standard
  Base64. This may include personal data and the entire charging session. The recipient can omit the
  third replay argument, but must still supply an independent plan. No embedded authority is adopted.
- `inputsSha256` covers the ordered array of descriptors without `base64`. Each descriptor binds its
  original bytes by length and SHA-256. `targetSha256` covers the target object. `configurationSha256`
  covers profile, evaluation time, time basis, time zone database version, authority pin, effective
  policy, target digest and resource limits. Structured digests use UTF-8 canonical Styx JSON.
- `algorithms` lists the distinct hash and signature algorithms reached by the instrumented POI
  primitives, including attempted checks. A listed algorithm alone does not establish acceptance.
  The meter key algorithms and the COSE report signature are separate observations.
- `createdAt` records when the report was created, by the wall clock of its creator (`Date.now`
  unless `options.now` is given). `evaluatedAt` is the time the plan chose for the evaluation and may
  lie long before. Both are signed. Neither the creation time nor the creator's clock is evidence of
  when the evaluated documents existed.
- An exact replay (the default) requires the same software, version, configuration, input descriptors,
  decisions, trace and counters. Only `createdAt` and the measured `usage.elapsedMs` are excluded from
  comparison. Their original values are signed, and the replay records its own.
  `{ match: 'findings' }` compares only profile, evaluation time, time basis, authority pin, effective
  policy, target digest, resource limits, `inputsSha256` and the decision. It confirms the report of an
  earlier version or of other software, whose software, time zone database version, trace, algorithms
  and counters may differ. `software.name` may therefore name any implementation.
  Use an injected monotonic clock only for controlled tests. An interrupted replay cannot promote
  a prior decision to success. Timeouts and caller cancellation may differ between runs.
- `invalid` records a refusal. `incomplete` records resource exhaustion, cancellation or timeout.
  Replay can reproduce either. `REPORT_MISMATCH` indicates a different replay, `REPORT_INVALID`
  a malformed report or request, and `REPORT_SIGNER_UNTRUSTED` a key or header mismatch.
  Use `check()` around throwing APIs when a structured refusal is needed.

## Wire profile and limits

JSON is canonical Styx JSON. Timestamps, limits and counters are safe integers. Preserve the exact
encoding, including the absence of a BOM or a final newline. The Metrological CBOR representation
uses the existing deterministic text-keyed JSON subset. This profile contains no measured quantity
fields and applies no inferred quantity tags. Unknown fields, unsupported versions, duplicate keys,
noncanonical encodings and inconsistent digests are refused.

The tagged COSE_Sign1 envelope carries the deterministic report bytes. All three headers are
protected. They bind the explicit algorithm, the SHA-256 COSE key thumbprint and
`application/vnd.openchargingcloud.wwcp-poi-verification-report+cbor`. The unprotected header
must be empty. Choose the authorized signer and allowed algorithm out of band. The regression
suite covers Ed25519, ML-DSA-65 and ML-DSA-44-Ed25519.

The report profile allows up to 1,024 sources totaling 16 MiB and a 32 MiB report. Use the
[operation limits](../resource-limits.md) to bound verification. Byte capture, manifest generation,
serialization and report signing occur outside the recorded verification budget. The elapsed
counter records whole milliseconds. Budgeted runs isolate measurement key caches so prior work
cannot alter the outcome.

See [REQ-REPORT-001 through REQ-REPORT-012](traceability.md#req-report-001) and the
[regression tests](../../tests/verificationReport.test.ts) for executable examples.
