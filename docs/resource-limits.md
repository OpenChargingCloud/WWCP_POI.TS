# Resource limits and performance

## Run a bounded review

Create one [VerificationBudget](../src/verificationBudget.ts) per synchronous operation. Load local policy
and the original bytes first. Parse the evidence inside the callback to include wire size and JSON depth.
The optional trace and every synchronous call into this copy of the library share the same operation.

```ts
import {
    check, parseJSONBytes, VerificationBudget, VerificationTrace, verifyHistoricalMeterEvidence,
} from '@open-charging-cloud/wwcp-poi';

const trace = new VerificationTrace();
const budget = new VerificationBudget({
    limits: { maxMeasurementTimes: 100, maxSignatureVerifications: 256 },
    signal: controller.signal,
});
const result = check(() => budget.run(() => {
    const evidence = parseJSONBytes(historicalEvidenceBytes);
    return verifyHistoricalMeterEvidence(context, evidence, request, policy, trace);
}));

if (!result.ok && result.incomplete) {
    console.error('Verification incomplete', result.reasonCode, budget.usage);
}
```

Here `context` is an already authorized trust context. To include its construction, call
`TrustContext.create` inside the same callback. The [benchmark](../tests/build/verification-benchmark.mjs)
does this for each measured operation. The defaults apply only when the caller uses a budget.
Unscoped offline calls retain their format, certificate and authorization checks. HTTP clients create
a budget per call as described below.

Always make decisions from the outer result. A caught interruption is sticky until the operation
exits, even if a nested verifier normally ignores a rejected signer or tries a different station version.
A failed `check` with `incomplete: true` leaves the claim undecided. Do not publish intermediate results
or perform irreversible actions in the callback. A normal invalid signature remains a verification refusal.
The [trace](verification-trace.md) marks pending parents `incomplete` where a step could be recorded.
A zero-step budget can prevent recording the root. A timeout at the final check can occur after
individual checks succeeded. A trace alone never authorizes a result.

## Online requests

All `POIClient` operations, including static trust list discovery and multi-origin comparison,
start a fresh budget. Set `budget` on the constructor or the trust list options. The defaults are
32 requests (`maxRequests`), 64 MiB total (`maxTotalBytes`) and the verification limits below
(`budget.limits`). Request counts include failed fetch attempts. Bytes count decoded body chunks
read by the client, including bodies later refused. Content-Length alone does not spend the budget.
A non-streaming adapter allocates its whole response before the client can check its size.

Each server asked has an equal share of the time left until the deadline, the last one all of it. A server
that has not answered when its share is over is passed over, and it is asked nothing more once the share is
used up. Time a server leaves unused goes to the next ones. Verification running when the share ends is completed.

The original per-response `timeout` and `maxResponseSize` remain local to each attempt.
A local failure permits failover within the shared limits. An aggregate interruption rejects the
whole call, even after enough sources have answered. The monotonic deadline covers waiting, parsing,
verification and retries. Setting the response timeout to Infinity leaves this deadline in force.
An already aborted caller signal prevents any request. An in-flight caller abort preserves its reason.
A stalled adapter is raced against cancellation. External work can continue if the adapter ignores
its abort signal. Streaming reads request cancellation on excess.

Each synchronous verification phase re-enters the same operation. No ambient budget is installed
while awaiting I/O. Concurrent calls do not share counters or caches. As with offline budgets,
synchronous CPU work is interrupted at polling points. `budget.clock` is a monotonic millisecond
clock for deterministic testing, separate from the protocol evaluation time.

## Local defaults and units

These are starting values for review, chosen for this implementation. They are configurable independently
of the protocol. Limits must be nonnegative safe integers. An exact count fits. The time deadline is
exclusive. A value of zero permits no work of that kind. The parser's fixed depth limit still applies.

| Field | Default | Scope and purpose |
| --- | ---: | --- |
| `maxDocumentBytes` | 16 MiB | Per JSON text or UTF-8 input to the POI parser, including whitespace. Matches the default HTTP size limit. |
| `maxNestingDepth` | 256 | JSON value depth from a root at zero. Matches the parser ceiling. |
| `maxSignatures` | 256 | Per guarded signature or attestation list, before mapping or enumerating the entries. |
| `maxSignatureVerifications` | 4,096 | Total POI signature primitive attempts and X.509 signature dispatches, including failed attempts. Cache hits are separate. |
| `maxHashes` | 100,000 | Total calls to the library's `hash` function, including Merkle work. Excludes internal hashes of providers, key thumbprints and signature algorithms. |
| `maxHistoricalVersions` | 64 | Supplied versions per historical evidence object, before station proof parsing. |
| `maxMeasurementTimes` | 4,096 | Submitted timestamps per historical request, including duplicates. |
| `maxMeterCandidates` | 8,192 | Total candidate checks. The product of distinct times and versions must fit the remaining allowance before the first candidate. |
| `maxCheckpoints` | 256 | Per guarded list in histories, session evidence, checkpoint lines and archives. Price checkpoints and related station checkpoints also share a combined cap. |
| `maxMerkleProofDepth` | 64 | Siblings per Merkle audit path at parsing and reconstruction. Tree shape and index rules still apply. |
| `maxArchiveCommits` | 10,000 | Per segment, both the commit ID list and the commits following the base. |
| `maxPriceStatements` | 1,024 | Per session price statement or inclusion proof list and per station price statement list. |
| `maxTraceSteps` | 50,000 | All nested trace steps created in this operation. Parent steps reserve space before children. |
| `maxVerificationTimeMs` | 30,000 | Elapsed monotonic milliseconds per operation. Independent of signed measurement times and historical authorization deadlines. |

`DOCUMENT_TOO_LARGE`, `NESTING_LIMIT_EXCEEDED` and `SIGNATURE_LIMIT_EXCEEDED` identify input limits.
`VERIFICATION_BUDGET_EXCEEDED` identifies exhausted hash, signature or candidate counters.
Other collection limits return `RESOURCE_LIMIT_EXCEEDED`. Expiration returns `VERIFICATION_TIMEOUT`
and a caller cancellation returns `VERIFICATION_ABORTED`. Invalid configuration, a non-monotonic
clock, reuse or a nested budget returns `INVALID_POLICY`.

## Execution boundary

The budget applies to one synchronous JavaScript call stack. It is installed on entry and released
in a finally block. Use one package instance for the budget and the verifier. Do not pass an async
function or start independent work from the callback. A different worker or package copy has its own
scope. `budget.usage` is a frozen snapshot available after the operation, including after failure.

Time and cancellation are cooperative. The verifier polls at operation and step boundaries, during
parsing and at instrumented work sites. A single cryptographic primitive can finish after the deadline.
An abort event scheduled on the same blocked JavaScript thread cannot interrupt that primitive.
For hard wall-time or memory isolation, run the verifier in a disposable worker or process with
external supervision. Check transport size before buffering. Already materialized objects bypass
wire size and JSON parser depth checks. The limits bound specific collections and operations,
not total heap use or all code in third-party libraries.

## Reuse and review

The meter verifier reuses the attestations of the exact station verification for revocation checks.
It still evaluates every candidate at the requested time. The price verifier indexes statement
digests and the archive verifier indexes commit boundaries. A duplicate price statement still has
its own signature checked.

Within a budget the positive POI signature cache compares algorithm, curve, canonical signature,
public key bytes and signed input bytes. It retains copies of at most 128 entries with combined key,
input and signature length up to 16,384 per entry (bytes for key and input, characters for the Base64 signature). Separate caches keep up to 32 successful SPKI
decodes and 32 parsed certificates keyed by their complete Base64 encoding up to 16,384 characters.
Every operation starts with empty caches. Authorization, holder policy, validity intervals, certificate
chains and revocation decisions are evaluated again. Review the [boundary tests](../tests/verificationBudget.test.ts)
and the [verifier coverage configuration](../vitest.verifier.config.ts).

## Repeat the benchmark

```sh
npm ci
npm run benchmark
npm run benchmark -- --samples=100
```

The default is 20 samples after two warmup runs per case. The runner checks each original fixture
digest and the expected bindings and witnessed publication. It writes
`artifacts/verification-benchmark.json` with runtime metadata, fixture sizes, trace sizes, work
counters, timings and memory observations. Timing covers parsing, trust construction, historical
assignment and publication. File access, fixture digest checks, initialization of local pins and
trace serialization are outside the timed interval. The fixtures carry composite meter keys.
The independent OCMF signature checks are described in [composite-audit.md](composite-audit.md).

The five standard cases use both original readings. The additional P-384 cases select the first
reading, interpolate eight query times or repeat the same signed version four times. These measure
selection work without claiming additional signed readings or independent commits. Two controls
omit trace collection or omit the budget and its caches. The original fixture byte count remains
the same in these synthetic cases. The unbudgeted control has no work counters.

Median uses the middle sample or mean of the middle pair. P95 and P99 use nearest rank. At
20 samples P99 is the maximum. Heap deltas can be negative after garbage collection. Maximum RSS
is for the whole process. Compare repeated runs on an idle machine with the same runtime and
inputs. Wall time and memory are observations, not acceptance thresholds.
