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
| How do I reproduce a signed or unsigned verification decision? | [Verification reports](verification-report.md) |
| How can I collect or verify the evidence offline? | [Audit package](package.md) |

## Scope and baseline

Review a specific checkout of the TypeScript library. Record the commit and any changes.
The section references use [WWCP/POI SPECIFICATION.md at 6eb8473](https://github.com/OpenChargingCloud/WWCP_POI/blob/6eb8473d6839549b3a9d7cbab808109555929f9b/SPECIFICATION.md)
(Git blob `e8b68ab0931ce543a7cd5d6cc0cfb2e7e46e235d`). The [offline copy](SPECIFICATION.md)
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

## Review authority, measurement and recovery decisions

The [specification review](specification-review.md) links the pinned text to testable rules.
The following paths illustrate how to distinguish a parser decision from an authenticated result.

| Scope | Start with | What to check |
| --- | --- | --- |
| Measurement and document keys, sections 14.1 to 14.3 | [Same-serial meters](traceability.md#req-meter-022), [historical selection](traceability.md#req-meter-057), [checkpoint conflict](traceability.md#req-meter-063) | Compare two independently signed versions separately and together. Equal assignments select the ordinal minimum. Different checkpoints in the same epoch and sequence fail even when each proof verifies in isolation. |
| Authority, sections 13.1 to 13.4 | [Known and unknown signers](traceability.md#req-trust-010), [historical intervals](traceability.md#req-meter-011), [holder groups](traceability.md#req-trust-017) | Check the actual holder count. Repeat at a shared interval endpoint, in a gap and in an overlap. Persist the last accepted discovery state in the consuming application and reconstruct authorization from current decisions. |
| Absence, archives and recovery, sections 14.12 to 14.14 | [Absence roots](traceability.md#req-absence-003), [archive binding](traceability.md#req-record-018), [operator identity](traceability.md#req-recovery-023), [recovery proposal](traceability.md#req-recovery-025) | Authenticate the expected ETag externally. Rebuilding an archive tree cannot replace a checkpoint. Verify that only authorized credentials and change times differ after recovery. Keep the old anchor until the caller explicitly approves the proposal. |

## Review a PTB XML calibration certificate

[REQ-PTB-001 through REQ-PTB-014](traceability.md#req-ptb-001) describe the implementation profile
of example A17 from WWCP_POI 9634070. The pinned specification predates this fixture.
Run `npx vitest run tests/ptbCalibrationCertificate.test.ts` with the locked dependencies.
Keep the [original XML](../../tests/vectors/csharp-9634070/published/EM-LAB-DCC-2026-0815.xml)
and [network](../../tests/vectors/csharp-9634070/published/QA.json) together.

1. Check SHA-256 of the UTF-8 XML bytes against
   `ccb36b787e6825a6902e18e5fcdc71281ea73c7ee0f1eb0cbbb6cae7457a2ef8`.
   XML signature verification separately checks the transformed document and canonical SignedInfo.
2. Follow the [signer and accreditation checks](traceability.md#req-ptb-004). A date-only issue
   time covers the whole UTC day. Each key must also be valid at evaluation. Repeat with the second
   signer's revocation exactly at the later of day end and evaluation, then one millisecond later.
3. Compare [equipment binding](traceability.md#req-ptb-009) with the selected EVSE. A signed
   serial mismatch and a certificate for another EVSE fail at different stages.
4. Review the [combined result](traceability.md#req-ptb-014). Allowing failed or overdue
   calibration preserves the finding in the trace and precludes a full metrological chain.
   The tests re-sign changes to exercise decisions beyond signature verification. Generated test keys
   and signatures vary between runs. The frozen A17 digest remains fixed.

## Review templates, offers and signed statements

1. Reverse the [tariff template order](traceability.md#req-template-002). Compare the stored IDs,
   resolved currency and effective tree. Check that the [elements](traceability.md#req-template-003)
   come from one source. Remove an operator group member, then repeat with an absent
   [provider target](traceability.md#req-group-002). Only the provider reference may dangle.
2. Compare offers at the [shared endpoint](traceability.md#req-offer-014), a millisecond later
   and across both [Berlin clock changes](traceability.md#req-offer-015). For a provider conflict
   introduced by another party, check the later start and the [ordinal tie-break](traceability.md#req-offer-011).
3. Check the [price sequence](traceability.md#req-price-047) against the previous supplied observation
   of the same entity. The reader applies the section 12.2 advance limit to that pair. An isolated
   observation establishes no prior history. Use `verifyPriceStatementChain` for a contiguous chain.
4. Compare the [price roots](traceability.md#req-price-049) with the independent Node SHA-256 recursion.
   The test covers sizes zero through nine and all 45 nonempty leaf positions. A matching root alone
   authenticates neither the operator nor the checkpoint. Recheck the [retained session](traceability.md#req-session-002)
   using separately trusted witnesses. Keep the original bytes with the application.
5. Test [reservation expiry](traceability.md#req-status-021) at each endpoint and one millisecond outside.
   The signed provider ID uses `DE-EMP` form. Check the [signing purpose](traceability.md#req-status-006)
   separately from structural parsing. Server storage, live status updates and admission policy require
   review of the deployment.

## Reproduce boundary decisions

- For [standalone entities](traceability.md#req-etag-003), compare both computed tags to a digest of the embedded content. A change to nested data must invalidate the tags. For [preconditions](traceability.md#req-tree-010), section 8.3 takes precedence over the legacy reader's treatment of a JSON digest labelled `effectiveTree`.
- For [change signatures](traceability.md#req-change-020), the local tests generate keys for all 24 algorithm names, from fixed test seeds but the RSA key, which each run generates anew. They exercise the same COSE provider used by the verifier. Use the frozen cross-implementation fixtures as separate interoperability evidence.
- For [holder renewal](traceability.md#req-owner-032), inspect the certificates added and removed relative to the authenticated version. Repeat the change with the other holder's identity and with a signing key. Then try [member recovery](traceability.md#req-owner-033) together with renewal. Recovery still needs the required identities.
- For [tree reconstruction](traceability.md#req-tree-006), compare the recursive implementation with the iterative Node reference in [protocolReview.test.ts](../../tests/protocolReview.test.ts). Check every leaf of the uneven trees, then remove and append siblings.
- For [checkpoint intervals](traceability.md#req-checkpoint-009), the test recomputes the identifier after changing the fields. Compare with [snapshot import](traceability.md#req-checkpoint-005) to separate structural validity from trust.
- For [competing branches](traceability.md#req-commit-028), compare the selected commit and the most recent quorum-backed revision. A null `headQuorumAnchoredRevision` means the selected branch has no demonstrated quorum. The client must decide whether to use that branch.

- For [epoch changes](traceability.md#req-trust-040), compare the inclusive endpoints with the re-signed one millisecond violations. A policy change requires exact activation. The [ETag case](traceability.md#req-trust-041) changes the predecessor while retaining valid signatures.
- For [meter trust](traceability.md#req-meter-071), empty pins fail under the [default policy](traceability.md#req-meter-070). With `allowEmptyTrustedCertificates: true` they behave like omitted pins. Require a nonempty pin set for CA anchoring. Independently test `requireCertificateChain` on a key without certificates.
- For [session prices](traceability.md#req-price-007), compare agreement, applicability, publication, pre-start witnesses and [customer consent](traceability.md#req-consent-007) individually. A successfully returned report can contain an adverse verdict. Check the named field in each matrix observation against the frozen result.
- For [offers](traceability.md#req-offer-005) and [costs](traceability.md#req-cost-007), inspect the time zone, each slice, billed quantities and limits before comparing currency totals. Missing gross amounts can leave VAT unknown.
- For [QI-Digital](traceability.md#req-qi-002), compare serial and firmware changes, then check issuer validity at signing and evaluation. For [status](traceability.md#req-status-004), reconcile up, down and unknown durations against the supplied window and check the target before rounding.

The independent SHA-512 tree test in [authorityReview.test.ts](../../tests/authorityReview.test.ts)
checks record structure for one and 1024 entries. It does not authenticate the synthetic entries.
The signed lifecycle vectors separately exercise operator and witness verification. The local
[long-term replay policy](long-term-evidence.md) adds evidence requirements beyond section 14.13.

## Reproduce the decision

Use the repository root and a clean working copy. Record the operating system, CPU architecture,
tool versions, source identity and lockfile. Prefer Node 26 for the independent OpenSSL check.
CI also runs the main suite on Node 24.11.0 (the minimum) and the latest Node 24 release. Inspect the commit signature against an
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
Mark a range partial when a specific review question remains open. Linked ranges provide focused
evidence. Review the stated exclusions and individual clauses before drawing a conformity conclusion.
Keep requirement IDs stable across refactors. Each implemented rule needs a source, threat IDs,
an exported implementation symbol, positive and negative test titles with distinct expected
observations, and any relevant trace IDs and codes. Use literal Node `test` or `it` titles
unique within a file. List the exact suite names for repeated profile tests. For generated
conformance tests specify the frozen vector file, group and ID and the exact Vitest title.
For accepted session price reports, `vector.verdict` can name a `field` and `value`.
The checker verifies the value and its positive or negative meaning for that field.
For head-selection vectors the same pair is mandatory and names `headQuorumAnchoredRevision`.
The revision must match the frozen result, including an explicit null for absent quorum backing.
The checker rejects inapplicable cases, known TypeScript deviations and wrong outcomes.
The JSON vector remains the source of the expected result.
The expected observations of tests are statements of the review: the checker confirms that the named
tests exist once, pass and are described differently, not that a test asserts the statement. Read
the test for that. One test may exercise both sides of a boundary.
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
