# Software separation for external review

The unit of review is the TypeScript source module. Start with the [reviewed graph](software-boundary.json).
Its `roots` list names 21 entry modules for key selection, historical measurements, long-term evidence, proofs,
trust transitions, prices, cost and related decisions. Follow each module's `dependencies`
to find all local code that could contribute, including type imports and re-exports.
The [matrix](traceability.md) must point inside that set.

| Role | Scope at this revision | Review action |
| --- | --- | --- |
| verification | 91 modules reachable from the roots, including shared code | Inspect each changed decision and dependency, including the ambient inputs below. |
| transport | `src/client.ts` | Inspect HTTP retrieval, response limits and the caller's choice of endpoint separately. Treat retrieved bytes as untrusted. |
| exports | `src/index.ts` | Public entry with re-exports only. Consumers can access both transport and verification through it. |
| support | `src/live.ts`, `src/verifier/evTaler.ts` and three `src/evTaler/` modules | Review separately if the application uses live or payment workflows. A new dependency from verification brings the target into scope. |

## Reproduce the check

Run `npm run audit:boundary` with the locked development dependencies. The checker parses
every file in `src/` with TypeScript. It rejects imports back through the package entry,
imports of the client outside the entry, unresolved local targets, indirect imports and
unapproved package imports. It also checks selected host API identifiers such as `fetch`,
`WebSocket`, `process` and storage APIs. The dependency list includes direct uses of
`@noble/curves`, `@noble/hashes`, `@vanaheimr/cose` and `@vanaheimr/metrological-cbor`.
Review those implementations and their dependencies using the lockfile and SBOM.

For a proposed change, inspect the source diff and check whether the root list still covers
the relevant application decisions. Run `node scripts/boundary.mjs --write` to generate a
candidate graph. Review the diff in `docs/audit/software-boundary.json` before accepting it.
Record the reason for any scope change. Run `npm run audit:check` again. The audit package
adds SHA-256 digests of the individual source modules to the graph in
`reports/software-boundary.json`. Compare those digests even when the graph is unchanged.

## Inputs outside the data file

| Input | Effect on replay |
| --- | --- |
| Wall clock | Check `Date.now` uses in common code, the client, checkpoint evidence, epoch recovery and historical verification. Record the evaluation time. Epoch recovery requires an explicit evaluation time and checks the new operator at the signed ceremony time; a document naming no `signedAt` is checked now before it is refused, in the order of WWCP_POI3. |
| Monotonic clock | `verificationBudget.ts` uses `performance.now` for elapsed time. Record resource limits and distinguish budget exhaustion from invalid evidence. |
| Time zones | `network/timeZones.ts` consults host Temporal support. Record the runtime and time zone data used for calendar decisions. |
| Randomness | `crypto/rsa.ts` uses `crypto.getRandomValues` for probabilistic primality checks. Random samples can differ across runs. |
| Network | Only the HTTP client may reference `fetch`. Preserve the exact response bytes for offline verification. |

This is a static review aid. The roles share a runtime and an npm package. The check cannot
establish runtime isolation, detect every alias or computed property, or constrain callbacks,
transitive libraries and build tools. Review the host, application policy, key provisioning,
UI, update process and operating-system controls separately. Only the complete integration
can establish which software is legally relevant to a particular measuring system.
