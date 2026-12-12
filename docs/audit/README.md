# External review of WWCP_POI.TS

Start with one decision. Can the consumer use a particular key for **both readings** of a
session if the key becomes compromised exactly at the second reading? The procedure below
uses the same signed file twice. Only the local compromise decision changes.

| Review question | Start here |
| --- | --- |
| Who can authorize a key or a witness? | [Trust model](trust-model.md) |
| What can still go wrong after verification? | [Threat model](threat-model.md) |
| Which conditions must hold? | [Requirements catalogue](requirements.md) |
| Which protocol sections still need evidence? | [Specification review](specification-review.md) |
| Was protection renewed in time? How can generated tests be replayed? | [Long-term evidence](long-term-evidence.md) |
| Where can the verifier access host services? | [Software separation](software-separation.md) |
| Do fresh builds match the shipped bytes? | [Reproduction procedure](reproducibility.md) |
| Which source symbol, tests and observations correspond to a condition? | [Traceability matrix](traceability.md) |
| Which checks address a specific threat? | [Reverse index](traceability.md#threat-index) |
| How can I collect or verify the evidence offline? | [Audit package](package.md) |

## Scope and baseline

Review a specific checkout of the TypeScript library. Record the commit and any changes.
The section references use [WWCP/POI SPECIFICATION.md at 75c3ab5](https://github.com/OpenChargingCloud/WWCP_POI/blob/75c3ab56f0005551c52b76c5c2ae38773f8d9578/SPECIFICATION.md)
(Git blob `f0a612cee52014dbd19899c7e5a3d66657ba0a4e`). The [offline copy](SPECIFICATION.md)
is reproduced verbatim from that AGPL-3.0 repository. The audit checker pins the original bytes by
SHA-256. The catalogue states testable criteria for a selected verification scope.
A section number identifies the subject. It does not assert conformance with every clause
of that section. Local policy and implementation profile rows identify project decisions.
The catalogue contains no regulatory approval criteria.

The review covers the decision paths below. The package also implements other features,
including change replay, payment workflows, status and cost calculation. See the
[feature inventory](../../README.md#what-is-ported-and-what-is-not-yet) for the wider scope.
Review the release environment, consuming application and physical device separately.
In particular, this guide does not establish a legally relevant software boundary or certify a device.

## Reproduce the decision

Use the repository root and a clean working copy. Record the operating system, CPU architecture,
tool versions, source identity and lockfile. Prefer Node 26 for the independent OpenSSL check.
CI also runs the main suite on Node 22.18 and 24. Inspect the commit signature against an
independently obtained release key when establishing provenance.

```sh
git rev-parse HEAD
git status --short
git rev-parse HEAD:package-lock.json
node --version
npm --version
npm ci
```

Preparation can require network access. For an isolated review, provision the checkout,
the locked dependencies and platform-specific binaries first. A complete matching npm cache
allows `npm ci --offline --no-audit`. Install the matching Playwright Chromium in advance
if reviewing browser behavior. Keep the approved policy separate from the input.
All sample identities are test identities.

Run the following offline with the dependencies installed. The two example commands check
their own expected outcome and exit successfully for the expected refusal as well.

```sh
npm run audit:check
npm run vectors:check
node --import tsx examples/verification-trace.ts
node --import tsx examples/verification-trace.ts --revoked
```

Compare [the case](traceability.md#req-meter-002), [example source](../../examples/verification-trace.ts),
[manifest](../../tests/vectors/composite/manifest.json) and [fixture policy](../../tests/vectors/composite/policy.json).

| Observation | Baseline | Compromise at 2026-06-01 10:30 UTC |
| --- | --- | --- |
| Local authorization | Accepted | Accepted |
| First reading at 10:00 UTC | Selected | Selected |
| Second reading at 10:30 UTC | Selected | Rejected at the inclusive cutoff |
| Checkpoint and witness | Inclusion and one authorized witness | Publication stage not reached |
| Final JSON | `ok: true` | `ok: false`, `reasonCode: METER_KEY_REVOKED` |

Both outputs must give fixture SHA-256
`d5353d3389c08c46d7393623988b8a98f64e57c924eb6d2a8c74e443a19d6163`.
Compare the first differing candidate at the second reading before interpreting the outer
failure. The [boundary test](../../tests/historicalMeasurements.test.ts) also checks the
one-millisecond difference with its own history fixture. Keep each fixture and its policy together.
The [trace guide](../verification-trace.md) explains the step metadata and stable reasons.

## Follow the evidence through the code

| Stage | Inspect | Decision or output |
| --- | --- | --- |
| Acquire and decode | [Optional client](../../src/client.ts), [parser](../../src/json/parse.ts), [canonical JSON](../../src/json/canonical.ts) | Treat received bytes as untrusted. Retain the original signed input alongside any normalized representation. |
| Establish authority | [Local pins](../../src/proofs/trustContext.ts), [succession](../../src/verifier/trustTransitions.ts) | Select trusted identities and check distinct holders under the applicable statement. |
| Reconstruct station | [Proof](../../src/proofs/stationProof.ts), [station selection](../../src/verifier/chargingStation.ts) | Bind the requested equipment to the authenticated root. |
| Bind measurements | [Key selection](../../src/verifier/measurementKeys.ts), [historical decisions](../../src/verifier/historicalMeasurements.ts) | Produce a per-time binding for the caller. Review compromise, ambiguity, gaps and publication separately. |
| Verify session claims | [Prices](../../src/verifier/sessionPrices.ts), [receipts](../../src/verifier/pricePublication.ts), [QI-Digital](../../src/verifier/qiDigital.ts) | Distinguish applicability, publication, consent and document scope. |
| Retain history | [Archives](../../src/verifier/archiveRedaction.ts), [checkpoint records](../../src/verifier/checkpointEvidenceRecord.ts) | Distinguish integrity from authorized coverage, renewal and independent witnessing. |
| Interpret results | [Reasons](../../src/errors.ts), [trace](../../src/verificationTrace.ts), [limits](../resource-limits.md) | Check the typed result and required policy fields. Treat interrupted work as undecided. |

For a price dispute compare [strict and diagnostic outcomes](traceability.md#req-price-002).
An assessment may still identify a tariff when required publication is missing.
For archive disputes require [trusted coverage](traceability.md#req-archive-002).
An intact segment alone cannot establish authority.

## Cryptographic review and independent checks

Inspect [hash selection](../../src/crypto/hash.ts), [signature dispatch](../../src/crypto/signature.ts),
[public key parsing](../../src/crypto/publicKeys.ts) and [certificates](../../src/crypto/certificates.ts).
Record the selected epoch and usage restrictions, algorithm, key encoding and identifier,
signed bytes, digest and authority at the relevant time. Keep POI signatures, certificate
signatures and the two components of a composite meter signature separate. The
[profile table](../composite-meter-keys.md) gives OIDs, component lengths, ordering and the
full SPKI fingerprint rule.

On Node 26 run `node tests/build/verify-composite-openssl.mjs` to check the OCMF components
independently. See [composite audit](../composite-audit.md) for reproduction and the optional
ChargyCore integration. The OpenSSL check establishes signature validity only.
A POI assignment alone cannot validate a measurement signature.

## Evaluate coverage and retain evidence

```sh
npm run audit:test
npm run test:coverage:verifier
```

The first command runs the Node suite and checks the resulting `artifacts/audit-node.json`.
CI retains this report alongside JUnit in the test results for each platform. For a report
from a different checkout path rerun the tests there. Preserve the command logs, revision,
policy, clocks, original bytes and report together. Keep the diagnostic trace access-controlled.
The second command produces branch coverage under `artifacts/verifier-coverage/`.
Review uncovered decisions separately. A passing test name cannot establish that its assertions
are adequate. Inspect the named assertions, especially when both cases share a test.

For the full development check, including the bundle and browser, run `npm run verify`
with Chromium installed. Record build or environment failures separately from failed evidence.
For every discrepancy record the requirement ID, first differing observation, actual outcome,
expected outcome and an owner. Document acceptance of any residual risks in the consuming system.

## Maintain the audit records

Edit [requirements.json](requirements.json), [traceability.json](traceability.json) and the
[review ranges](specification-review.json). Each range starts at the stated line and ends
immediately before the next range. The last includes the final nonblank line. Every heading
starts a range. Every WWCP/POI source section must link back to its requirement. The packaged
requirements report includes the section, interval and coordinates of explicit keywords.
Without an uppercase keyword the same range review still applies. Read the source in context.
The partial entries are a backlog for review of individual clauses, not a finding of implementation defects.
Keep requirement IDs stable across refactors. Each implemented rule needs a source, threat IDs,
an exported implementation symbol, positive and negative test titles with distinct expected
observations, and any relevant trace IDs and codes. Use literal Node `test` or `it` titles
unique within a file. List the exact suite names for repeated profile tests. For generated
conformance tests specify the frozen vector file, group and ID and the exact Vitest title.
The checker rejects inapplicable cases, known TypeScript deviations and wrong outcomes.
An accepted price report can contain an invalid consent verdict. The consent rows check
that field separately. The JSON vector remains the source of the expected result.
Add new threat entries as level-two headings with a stable THR identifier.

Run `npm run audit:generate` and review all generated Markdown diffs. Run `npm run audit:check` for
static consistency and checker regression tests. An open requirement, missing mapping,
unknown reference, unmapped trace ID or stale generated file fails the check. Run
`npm run audit:test` to establish execution evidence. Each required instance must pass.
The CI workflow performs the same comparison on its fresh Node report.

Catalogue coverage counts fully mapped requirements divided by the rules declared here.
It excludes external controls and unlisted protocol clauses. Review the catalogue diff
against the pinned specification whenever the scope changes. The checker cannot detect
an omitted requirement removed from both inputs, infer which assertions prove a rule,
or establish the provenance of an arbitrary JSON report.
