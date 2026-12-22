# Working on WWCP_POI.TS

## Local setup

- Use Node.js >=24.11.0 and the checked-in npm lockfile. Run `npm ci` in a fresh checkout. For browser tests install Chromium with `npx playwright install chromium` if needed.
- Read `git status --short` before editing. Keep unrelated work intact. Use the existing Git signing configuration for requested commits.
- Keep package code portable ESM. Use explicit relative `.ts` imports, strict TypeScript, four spaces, the existing license header and English documentation. Keep the public surface in `src/index.ts` as re-exports. Check both the declarations and the built package when changing it.

## Verification invariants

- Keep transport in `src/client.ts`. Offline verification must work with caller-supplied evidence and trust inputs, without network, storage or Node built-ins. The boundary check includes type-only imports.
- Preserve original bytes for evidence. Use the parsers in `src/json` and the protocol-specific canonicalization and decimal rules. Re-encoding a parsed document cannot recover its original bytes.
- Keep signature validity, authorized role, quorum, freshness and local policy separate. Count independent key holders. Never derive new trust from a report, a server majority or an observed head.
- Preserve authenticated conflicts, rollback constraints and transition evidence across replay. Historical inspection must never silently advance a current head.
- Propagate budget interruptions to the outer operation. Do not retry an exhausted budget as an ordinary invalid candidate. Keep caches scoped to the operation.
- Keep public reason codes, verification trace IDs, evidence formats and existing protocol vectors stable. Document intentional compatibility changes in `CHANGELOG.md` and cover both old and new behavior where relevant.

## Testing and review

- Run `npm run format` for source, examples, tests and tooling. Use `npm run format:check` to verify the result. Keep generated tables and frozen vectors excluded.
- Start with a focused regression, for example `npm run test:node -- tests/observedVersions.test.ts`. Include a positive case and a refusal that exercises the changed rule. For limits, test the exact boundary and the first excess. Use local fixtures and deterministic clocks.
- For a new verification rule update `docs/audit/requirements.json` and `docs/audit/traceability.json`. Reference real implementation symbols and literal test titles. Run `npm run audit:generate` and inspect the generated Markdown. When the source graph changes review `scripts/boundary.mjs`, then run `node scripts/boundary.mjs --write` and review the diff.
- For verifier changes run `npm run audit:test` and `npm run test:coverage:verifier`. Keep the per-module branch floors. Never regenerate frozen vectors or lower thresholds just to pass a test.
- `npm run verify` checks formatting and runs audit checks, vector checks, both type checks, lint, Node, bundle and Chromium tests and builds the distribution. Individual bundle and browser runs require a fresh `npm run build`. Report any omitted checks or environment failures.
- For dependency updates review the lockfile, engine minimum and transitive versions with `npm ls`. Run `npm outdated` and `npm audit`. Keep release and publication separate from local verification.
