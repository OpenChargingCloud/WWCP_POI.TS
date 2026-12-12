# Long-term verification and reproducible generated tests

Run `npm run example:long-term` from the repository root with the locked development dependencies.
The [example](../../examples/long-term-evidence.ts) reads the frozen
`lifecycle-evidence-renewal-sha384-to-sha512` vector. It uses test trust anchors, artificial
deadlines and simulated observations. Never import these settings into a production trust store.

## Inputs to preserve separately

| Input | Reviewer action |
| --- | --- |
| `authority` | Reconstruct the local TrustContext or HistoricalTrustContext from independently authorized keys and, where applicable, verified transitions. Set the intended evaluation instant explicitly. A historical operation still has its own authorization clock and deadline. |
| `targets` | Preserve the exact checkpoint JSON and operator material for each consecutive checkpoint in ascending order. Supply every checkpoint the decision must cover. |
| `chain` | Retain the records in sequence order starting at zero and the operator material for each record. Retain the original bytes as well as decoded values. Use the library JSON parser for decimal fidelity. |
| `observations` | Authenticate one independent receipt per record, including the latest expected record. Store the observation time in UTC milliseconds and the lowercase SHA-512 digest of the complete canonical record including signatures. |
| `policy` | Archive the full approved policy and its version, revocations and trusted witness keys alongside the decision. Verify the policy version against the retained policy bytes independently. |

A record links to the preceding **unsigned** content with the new record's hash algorithm.
That link alone does not establish when the previous signatures existed. The separate receipt
binds the full canonical signed record. Verify a timestamp service or archive's credentials,
time and receipt before passing its authenticated data to the library. Generating a receipt
from the submitted file at review time cannot establish historical existence. The verifier
cannot detect a withheld suffix if the caller also omits its trusted receipts.

## Decision procedure

1. Reparse inputs, check checkpoint identifiers and ordering, match each receipt and enforce
   chronological observation times no later than `authority.evaluatedAt`. Where an authority
   timeline was supplied, require exactly one authority from the earliest checkpoint through
   the evaluation instant. A single pinned context assumes one continuing local authority.
2. Authenticate the checkpoint operator and holder quorum using historical key statements,
   certificate validity, revocations and the configured witness threshold. Only signatures
   made by the time the first record was created can count. Apply the checkpoint identification
   hash policy through the first observation.
3. Reverify every record, all target digests, the predecessor link and each quorum. The
   mandatory operator quorum and any required witnesses must be present at every stage.
   Only algorithms in `recordAlgorithms` may count on a record. Permit classical algorithms
   there only by explicit local decision. The single-record API retains its own defaults.
4. For a hash, check the creation instant. For a signature, check its signing instant and
   the actual public key length. The permitted interval includes `from` and excludes `until`.
   Every protection interval must end strictly before `renewBefore`. The next independently
   observed record ends that interval, or the evaluation instant for the last record.
   A replacement cannot repair a missed deadline retroactively.

All times are integer UTC milliseconds. Minimum public key bytes refer to the uncompressed
EC point including its prefix, the raw OKP public key or the ML-DSA public key. Compare
lengths only within the configured algorithm. They are not security strength in bits.
This policy covers checkpoint identification hashes, record hashes and their direct
signatures. Identity certificates and transitions retain the existing trust verifiers'
rules. It does not evaluate arbitrary certificate chains, historical timestamp services,
the safety of an algorithm or the measurement itself.

In the fixture, the first receipt is at 12:13 UTC on 20 October 2026. A second receipt
at 12:15 preserves the first record before its 12:16 deadline. The final evaluation is
at 12:20. Moving the second receipt to 12:16 fails even though the renewal was signed earlier.

Inspect `protectedThrough`, the reported holders, witnesses and signature decisions.
An eligible signature can still represent a duplicate holder. Counts come from the distinct
holder and witness sets. Ineligible or invalid signatures may be ignored when a quorum
remains. The optional trace records the existing checkpoint and record verification steps.
On failure inspect `POIError.reasonCode` and, for an indexed `EvidenceChainError`,
`stage`, zero-based `index` and `cause`. A budget interruption leaves the review incomplete.
The verifier starts a default budget unless already running in a caller-supplied budget.

## Reproduce a generated case

```sh
npm run test:generated
WWCP_FUZZ_SEED=20261212 WWCP_FUZZ_RUNS=64 npm run test:generated
```

The first command runs the fixed regression tests and generated cases. The second matches
the additional Node 26 CI run. In PowerShell set each environment variable with
`$env:WWCP_FUZZ_SEED='20261212'` and `$env:WWCP_FUZZ_RUNS='64'` before the command.
The generator creates an independent deterministic xorshift32 stream for each case.
A failure prints its case seed. Reuse that seed, set the run count to 1 and select the
reported test with `npm run test:generated -- -t "test title"`. Preserve the seed,
revision and minimized input as a regression test when correcting a defect.

The [generators](../../tests/generated.test.ts) compare inclusion roots with an independent
level-by-level Node crypto reduction, vary sorted station sets, mutate sibling hashes and signed
fields, and exercise JSON round trips, malformed bytes, duplicate names and resource limits.
The [renewal tests](../../tests/longTermEvidence.test.ts) vary observation times around the
deadline and exercise authority, key, revocation and signature failures. The generated
tests are bounded property and mutation tests. They provide no exhaustive coverage guarantee
and do not replace independent protocol verification.
